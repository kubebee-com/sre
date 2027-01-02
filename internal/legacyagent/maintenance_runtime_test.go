package legacyagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/maintenance"
)

func clearMaintenanceEnvVars(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"SRE_MAINTENANCE_GITOPS_REPO_URL",
		"SRE_GITOPS_REPO_URL",
		"SRE_MAINTENANCE_GITOPS_API_BASE_URL",
		"SRE_MAINTENANCE_GITOPS_BASE_BRANCH",
		"SRE_MAINTENANCE_GITOPS_BRANCH_PREFIX",
		"SRE_MAINTENANCE_CONFIG_PATH",
		"SRE_MAINTENANCE_PR_DRAFT",
		"SRE_MAINTENANCE_GITOPS_TOKEN",
		"SRE_GITOPS_TOKEN",
		"GITOPS_TOKEN",
		"GITHUB_TOKEN",
		"SRE_GITHUB_APP_ID",
		"SRE_GITHUB_APP_INSTALLATION_ID",
		"SRE_GITHUB_APP_PRIVATE_KEY",
		"SRE_MAINTENANCE_ALERTMANAGER_URL",
		"SRE_ALERTMANAGER_URL",
		"SRE_MAINTENANCE_K3S_RELEASE_URL",
		"SRE_MAINTENANCE_K3S_RELEASE_BASE_URL",
		"SRE_MAINTENANCE_CLUSTER_STATUS_URL",
		"SRE_MAINTENANCE_CLUSTER_STATUS_TOKEN",
		"SRE_MAINTENANCE_KURED_NAMESPACE",
		"SRE_MAINTENANCE_KURED_DAEMONSET",
		"SRE_MAINTENANCE_VAULT_NAMESPACE",
		"SRE_MAINTENANCE_LONGHORN_NAMESPACE",
	} {
		t.Setenv(k, "")
	}
}

func newReadOnlyKubeTestCluster(t *testing.T) (*httptest.Server, kubernetes.Interface) {
	t.Helper()
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "read only", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(corev1.NodeList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
				Items: []corev1.Node{{
					ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
					Status: corev1.NodeStatus{
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
						NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: "v1.35.6+k3s1"},
					},
				}},
			})
		case "/apis/apps/v1/namespaces/kube-system/daemonsets/kured":
			_ = json.NewEncoder(w).Encode(appsv1.DaemonSet{
				TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DaemonSet"},
				ObjectMeta: metav1.ObjectMeta{Name: "kured", Namespace: "kube-system"},
				Status:     appsv1.DaemonSetStatus{DesiredNumberScheduled: 1, NumberReady: 1},
			})
		case "/api/v1/namespaces/vault/pods":
			_ = json.NewEncoder(w).Encode(corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{{
					ObjectMeta: metav1.ObjectMeta{Name: "vault-0", Namespace: "vault", Labels: map[string]string{"app.kubernetes.io/name": "vault"}},
					Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
				}},
			})
		case "/api/v1/namespaces/longhorn-system/pods":
			_ = json.NewEncoder(w).Encode(corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{{
					ObjectMeta: metav1.ObjectMeta{Name: "longhorn-manager-1", Namespace: "longhorn-system", Labels: map[string]string{"app": "longhorn-manager"}},
					Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
				}},
			})
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{{
					ObjectMeta: metav1.ObjectMeta{Name: "pg-1", Namespace: "db", Labels: map[string]string{"cnpg.io/cluster": "pg", "cnpg.io/instanceRole": "primary"}},
					Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	client, err := kubernetes.NewForConfig(&rest.Config{
		Host:          kubeSrv.URL,
		ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	if err != nil {
		kubeSrv.Close()
		t.Fatalf("kubernetes.NewForConfig() error = %v", err)
	}
	return kubeSrv, client
}

func TestBuildMaintenanceServiceWiresStandaloneAgentConfigEndToEnd(t *testing.T) {
	clearMaintenanceEnvVars(t)

	const clusterYAML = "cluster:\n  k3s:\n    version: v1.35.6+k3s1\n"
	ghTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer solver-gitops-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":      "sha-live-1",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(clusterYAML)),
			})
		case "/repos/acme/myk3s/pulls":
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghTLS.Close()

	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer alertSrv.Close()

	kubeSrv, kubeClient := newReadOnlyKubeTestCluster(t)
	defer kubeSrv.Close()

	t.Setenv("SRE_MAINTENANCE_GITOPS_API_BASE_URL", ghTLS.URL)

	cfg := &config.Config{
		AlertmanagerURL:               alertSrv.URL,
		AgentSolverGitOpsRepo:         "https://github.com/acme/myk3s.git",
		AgentSolverGitOpsBaseBranch:   "main",
		AgentSolverGitOpsBranchPrefix: "sre-fix/",
		AgentSolverGitOpsToken:        "solver-gitops-tok",
	}

	svc := buildMaintenanceServiceWithHTTPClient(cfg, kubeClient, ghTLS.Client())
	if svc == nil {
		t.Fatal("expected non-nil maintenance service")
	}
	if svc.Cluster == nil || svc.Alerts == nil || svc.GitOps == nil {
		t.Fatalf("expected cluster, alerts, and gitops to be wired; got cluster=%v alerts=%v gitops=%v", svc.Cluster != nil, svc.Alerts != nil, svc.GitOps != nil)
	}

	status, err := svc.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if !status.Readiness.ReadyForMaintenance ||
		status.Sources.Kubernetes != maintenance.SourceOK ||
		status.Sources.Alertmanager != maintenance.SourceOK ||
		status.Sources.GitOps != maintenance.SourceOK {
		t.Fatalf("unexpected status snapshot: readiness=%+v sources=%+v", status.Readiness, status.Sources)
	}

	settings, err := svc.GetSettings(context.Background())
	if err != nil {
		t.Fatalf("GetSettings() error = %v", err)
	}
	if settings.Source.ConfiguredK3sVersion != "v1.35.6+k3s1" || settings.Source.FileSHA != "sha-live-1" {
		t.Fatalf("unexpected settings source: %+v", settings.Source)
	}

	dryRes, err := svc.UpdateSettings(context.Background(), "api-token", maintenance.UpdateSettingsRequest{
		Settings: maintenance.DefaultSettings(),
	}, true)
	if err != nil {
		t.Fatalf("UpdateSettings(dryRun) error = %v", err)
	}
	if !dryRes.DryRun || !dryRes.Changed || !strings.Contains(dryRes.Diff, "+  auto_maintenance:") {
		t.Fatalf("unexpected dry-run diff result: %+v", dryRes)
	}
}

func TestBuildMaintenanceServiceGitHubTokenFallbackAndFailClosedWithoutCreds(t *testing.T) {
	clearMaintenanceEnvVars(t)

	kubeSrv, kubeClient := newReadOnlyKubeTestCluster(t)
	defer kubeSrv.Close()

	// 1. Without any credentials, GitOps fails closed while live K8s status stays available.
	cfgNoCreds := &config.Config{
		AgentSolverReposJSON: `[{"key":"myk3s","url":"https://github.com/acme/myk3s.git","base_branch":"main","branch_prefix":"sre-fix/","default":true}]`,
	}
	svc := buildMaintenanceServiceWithHTTPClient(cfgNoCreds, kubeClient, nil)
	if svc == nil || svc.Cluster == nil || svc.GitOps != nil {
		t.Fatalf("expected read-only service without gitops when creds missing; got svc=%v cluster=%v gitops=%v", svc != nil, svc != nil && svc.Cluster != nil, svc != nil && svc.GitOps != nil)
	}
	if _, err := svc.UpdateSettings(context.Background(), "api-token", maintenance.UpdateSettingsRequest{Settings: maintenance.DefaultSettings()}, true); !errors.Is(err, maintenance.ErrGitOpsNotConfigured) {
		t.Fatalf("expected ErrGitOpsNotConfigured without creds, got %v", err)
	}

	// 2. GITHUB_TOKEN fallback wires GitOps using default repo from SRE_AGENT_SOLVER_REPOS_JSON.
	t.Setenv("GITHUB_TOKEN", "gh-fallback-token-secret")
	svcWithToken := buildMaintenanceServiceWithHTTPClient(cfgNoCreds, kubeClient, nil)
	if svcWithToken == nil || svcWithToken.GitOps == nil {
		t.Fatalf("expected GitOps wired via GITHUB_TOKEN fallback, got svc=%v gitops=%v", svcWithToken != nil, svcWithToken != nil && svcWithToken.GitOps != nil)
	}
	if meta := svcWithToken.GitOps.RepoMeta(); meta.RepoURL != "https://github.com/acme/myk3s.git" || meta.BaseBranch != "main" {
		t.Fatalf("unexpected GitOps repo metadata: %+v", meta)
	}

	// 3. providerSecretValues redacts GITHUB_TOKEN and SRE_MAINTENANCE_GITOPS_TOKEN.
	t.Setenv("SRE_MAINTENANCE_GITOPS_TOKEN", "maint-token-secret")
	secrets := providerSecretValues(cfgNoCreds)
	joined := strings.Join(secrets, "|")
	if !strings.Contains(joined, "gh-fallback-token-secret") || !strings.Contains(joined, "maint-token-secret") {
		t.Fatalf("expected maintenance and github tokens in providerSecretValues")
	}
}

func TestBuildMaintenanceServiceUsesReposJSONBranchWithLoadConfigArgs(t *testing.T) {
	clearMaintenanceEnvVars(t)
	t.Setenv("SRE_AGENT_SOLVER_GITOPS_REPO", "")
	t.Setenv("SRE_AGENT_SOLVER_GITOPS_BASE_BRANCH", "")
	t.Setenv("SRE_AGENT_SOLVER_GITOPS_BRANCH_PREFIX", "")
	t.Setenv("SRE_AGENT_SOLVER_REPOS_JSON", `[{"key":"myk3s","url":"https://github.com/acme/myk3s.git","base_branch":"production","branch_prefix":"maint/","default":true}]`)
	t.Setenv("GITHUB_TOKEN", "gh-token-from-env")

	// Use real config.LoadConfigArgs (which populates default "main" / "sre-fix/")
	// to verify SRE_AGENT_SOLVER_REPOS_JSON branch settings are preserved.
	cfg := config.LoadConfigArgs(nil)
	svc := buildMaintenanceServiceWithHTTPClient(cfg, nil, nil)
	if svc == nil || svc.GitOps == nil {
		t.Fatalf("expected GitOps wired from SRE_AGENT_SOLVER_REPOS_JSON; got svc=%v", svc)
	}
	meta := svc.GitOps.RepoMeta()
	if meta.BaseBranch != "production" || meta.Branch != "maint/auto-maintenance-settings" {
		t.Fatalf("expected base_branch=production and branch=maint/auto-maintenance-settings, got %+v", meta)
	}

	// Explicit SRE_AGENT_SOLVER_GITOPS_BASE_BRANCH takes precedence over repo JSON default.
	t.Setenv("SRE_AGENT_SOLVER_GITOPS_BASE_BRANCH", "staging")
	cfgOverride := config.LoadConfigArgs(nil)
	svcOverride := buildMaintenanceServiceWithHTTPClient(cfgOverride, nil, nil)
	if svcOverride == nil || svcOverride.GitOps == nil {
		t.Fatalf("expected GitOps wired with explicit base branch override")
	}
	if got := svcOverride.GitOps.RepoMeta().BaseBranch; got != "staging" {
		t.Fatalf("expected base_branch=staging with explicit env override, got %q", got)
	}
}

func TestBuildMaintenanceServiceIsolatesInvalidOptionalExternalConfig(t *testing.T) {
	clearMaintenanceEnvVars(t)

	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer alertSrv.Close()

	kubeSrv, kubeClient := newReadOnlyKubeTestCluster(t)
	defer kubeSrv.Close()

	// Invalid non-HTTPS K3s release URL and denied GitOps config path must fail closed
	// on those integrations without disabling live Kubernetes + Alertmanager telemetry.
	t.Setenv("SRE_MAINTENANCE_K3S_RELEASE_URL", "http://insecure.example.com/channels.json")
	t.Setenv("SRE_MAINTENANCE_CONFIG_PATH", "data/.vault/cluster.yml")
	t.Setenv("GITHUB_TOKEN", "gh-token")

	cfg := &config.Config{
		AlertmanagerURL:       alertSrv.URL,
		AgentSolverGitOpsRepo: "https://github.com/acme/myk3s.git",
	}

	svc := buildMaintenanceServiceWithHTTPClient(cfg, kubeClient, nil)
	if svc == nil {
		t.Fatal("expected maintenance service to remain available in read-only mode")
	}
	if svc.Cluster == nil || svc.Alerts == nil {
		t.Fatalf("expected K8s collector and Alertmanager to stay active; got cluster=%v alerts=%v", svc.Cluster != nil, svc.Alerts != nil)
	}
	if svc.GitOps != nil || svc.Releases != nil {
		t.Fatalf("expected invalid GitOps and K3s release feeds to fail closed; got gitops=%v releases=%v", svc.GitOps != nil, svc.Releases != nil)
	}

	status, err := svc.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if status.Sources.Kubernetes != maintenance.SourceOK || status.Sources.Alertmanager != maintenance.SourceOK {
		t.Fatalf("expected live K8s and Alertmanager status OK, got %+v", status.Sources)
	}
	if status.Sources.GitOps != maintenance.SourceUnconfigured || status.Sources.K3sReleases != maintenance.SourceUnconfigured {
		t.Fatalf("expected failed-closed integrations to report unconfigured, got %+v", status.Sources)
	}
}
