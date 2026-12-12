package agentharness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestE2E_RuntimeSelectionAndStrictMicroVMFallback(t *testing.T) {
	// 1. Cluster with kata-fc + gvisor under RuntimeAuto selects microVM.
	microVMClient := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "kata-fc"}, Handler: "kata-fc"},
	)
	rt, tier, err := ResolveRuntimeClass(context.Background(), microVMClient, Config{
		Enabled:          true,
		RuntimeClassName: RuntimeAuto,
	})
	if err != nil {
		t.Fatalf("ResolveRuntimeClass(auto with kata-fc) error = %v", err)
	}
	if rt != "kata-fc" || tier != IsolationTierMicroVM {
		t.Fatalf("got runtime=%q tier=%q, want kata-fc / microvm", rt, tier)
	}

	// 2. Cluster with only gvisor under RuntimeAuto falls back to gvisor.
	gvisorOnlyClient := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "crun"}, Handler: "crun"},
	)
	rt, tier, err = ResolveRuntimeClass(context.Background(), gvisorOnlyClient, Config{
		Enabled:          true,
		RuntimeClassName: RuntimeAuto,
	})
	if err != nil {
		t.Fatalf("ResolveRuntimeClass(auto fallback to gvisor) error = %v", err)
	}
	if rt != "gvisor" || tier != IsolationTierGVisor {
		t.Fatalf("got runtime=%q tier=%q, want gvisor / gvisor", rt, tier)
	}

	// 3. Explicit microvm request with strict fallback fails closed when no Kata/Firecracker exists.
	_, _, err = ResolveRuntimeClass(context.Background(), gvisorOnlyClient, Config{
		Enabled:          true,
		RuntimeClassName: RuntimeMicroVM,
		RuntimeFallback:  "strict",
	})
	if err == nil {
		t.Fatal("expected ResolveRuntimeClass(microvm, strict) to fail closed when cluster lacks microVM RuntimeClasses")
	}

	// 4. Explicit microvm request with fallback=gvisor degrades cleanly to gvisor.
	rt, tier, err = ResolveRuntimeClass(context.Background(), gvisorOnlyClient, Config{
		Enabled:          true,
		RuntimeClassName: RuntimeMicroVM,
		RuntimeFallback:  RuntimeGVisor,
	})
	if err != nil {
		t.Fatalf("ResolveRuntimeClass(microvm fallback gvisor) error = %v", err)
	}
	if rt != "gvisor" || tier != IsolationTierGVisor {
		t.Fatalf("got runtime=%q tier=%q, want gvisor / gvisor", rt, tier)
	}

	// 5. PreferredRuntimes prioritizes firecracker over kata-fc.
	customClient := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "firecracker"}, Handler: "firecracker"},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "kata-fc"}, Handler: "kata-fc"},
	)
	rt, tier, err = ResolveRuntimeClass(context.Background(), customClient, Config{
		Enabled:           true,
		RuntimeClassName:  RuntimeAuto,
		PreferredRuntimes: []string{"firecracker", "kata-fc"},
	})
	if err != nil || rt != "firecracker" || tier != IsolationTierMicroVM {
		t.Fatalf("PreferredRuntimes got (%q, %q, %v), want (firecracker, microvm, nil)", rt, tier, err)
	}
}

func TestE2E_SandboxPodIsolationAndReadOnlyGitOps(t *testing.T) {
	client := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "kata-qemu"}, Handler: "kata-qemu"},
	)
	runner := NewK8sJobRunner(client, Config{
		Enabled:          true,
		Namespace:        "sre",
		RuntimeClassName: RuntimeAuto,
		GitOpsRepoURL:    "https://github.com/example/gitops.git",
		GitOpsSecretName: "sre-gitops-token",
		OpenAISecretName: "sre-openai-secrets",
	})

	planJob, err := runner.BuildJobSpec("sre-solver-plan-codex-e2e", "prompt-cm", HarnessCodex, PhasePlan, map[string]string{
		"sre.kubebee.com/issue-id": "issue-1",
	})
	if err != nil {
		t.Fatalf("BuildJobSpec(plan) error = %v", err)
	}
	podSpec := planJob.Spec.Template.Spec
	if podSpec.RuntimeClassName == nil || *podSpec.RuntimeClassName != "kata-qemu" {
		t.Fatalf("RuntimeClassName = %v, want kata-qemu", podSpec.RuntimeClassName)
	}
	if planJob.Labels["sre.kubebee.com/isolation-tier"] != IsolationTierMicroVM {
		t.Fatalf("isolation-tier label = %q, want microvm", planJob.Labels["sre.kubebee.com/isolation-tier"])
	}
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		t.Fatal("agent pod must set AutomountServiceAccountToken=false")
	}
	if podSpec.EnableServiceLinks == nil || *podSpec.EnableServiceLinks {
		t.Fatal("agent pod must set EnableServiceLinks=false")
	}

	if len(podSpec.InitContainers) != 2 {
		t.Fatalf("expected 2 initContainers (guardrail-proxy + gitops-fetch), got %d", len(podSpec.InitContainers))
	}
	if podSpec.InitContainers[0].Name != "guardrail-proxy" || podSpec.InitContainers[0].StartupProbe == nil {
		t.Fatalf("unexpected guardrail-proxy initContainer: %+v", podSpec.InitContainers[0])
	}
	if podSpec.InitContainers[1].Name != "gitops-fetch" {
		t.Fatalf("expected gitops-fetch initContainer, got %q", podSpec.InitContainers[1].Name)
	}

	agent := podSpec.Containers[0]
	var gitopsRO *bool
	for _, vm := range agent.VolumeMounts {
		if vm.Name == "sa-token" {
			t.Fatal("agent container must never mount sa-token")
		}
		if vm.Name == "gitops" {
			ro := vm.ReadOnly
			gitopsRO = &ro
		}
	}
	if gitopsRO == nil || !*gitopsRO {
		t.Fatal("Phase 1 agent container must mount /workspace/gitops read-only")
	}

	envMap := make(map[string]corev1.EnvVar, len(agent.Env))
	for _, e := range agent.Env {
		envMap[e.Name] = e
	}
	for _, wantKey := range []string{"LD_PRELOAD", "SWARM_EGRESS_REQUIRE_PROXY", "SWARM_EGRESS_PROXY", "KUBECONFIG", "SRE_KUBE_PROXY_URL", "SRE_GITOPS_PROXY_URL", "HTTP_PROXY", "HTTPS_PROXY", "SRE_PROXY_TOKEN"} {
		if envMap[wantKey].Value == "" {
			t.Errorf("agent env %s missing", wantKey)
		}
	}
	if envMap["OPENAI_API_KEY"].ValueFrom != nil {
		t.Fatal("agent OPENAI_API_KEY must be loopback proxy token, never SecretKeyRef")
	}

	applyJob, err := runner.BuildJobSpec("sre-solver-apply-codex-e2e", "prompt-cm", HarnessCodex, PhaseApply, nil)
	if err != nil {
		t.Fatalf("BuildJobSpec(apply) error = %v", err)
	}
	for _, vm := range applyJob.Spec.Template.Spec.Containers[0].VolumeMounts {
		if vm.Name == "gitops" && vm.ReadOnly {
			t.Fatal("Phase 2 apply agent container should have writable /workspace/gitops for PR branch commits")
		}
	}
}

func TestE2E_GuardrailProxyKubePolicyAndRedaction(t *testing.T) {
	const (
		proxyToken = "proxy-secret-token"
		saToken    = "real-k8s-sa-jwt"
		leakSecret = "super-sensitive-db-password"
	)

	var seenAuths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"Pod","metadata":{"name":"app-1"},"note":"token=`+leakSecret+`"}`)
	}))
	defer upstream.Close()

	tokenDir := t.TempDir()
	tokenFile := filepath.Join(tokenDir, "token")
	if err := os.WriteFile(tokenFile, []byte(saToken), 0o600); err != nil {
		t.Fatal(err)
	}

	// Phase 1 proxy server.
	planProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePlan,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: upstream.URL,
		KubeTokenFile:    tokenFile,
		SecretValues:     []string{leakSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	planSrv := httptest.NewServer(planProxy.KubeHandler())
	defer planSrv.Close()

	doReq := func(srvURL, method, path, tok string, extraHeaders map[string]string) *http.Response {
		req, err := http.NewRequest(method, srvURL+path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Unauthorized caller is rejected.
	resp := doReq(planSrv.URL, http.MethodGet, "/api/v1/namespaces/default/pods", "wrong-token", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong proxy token status = %d, want 401", resp.StatusCode)
	}

	// Allowed Phase 1 read injects real SA token and redacts sensitive output.
	resp = doReq(planSrv.URL, http.MethodGet, "/api/v1/namespaces/default/pods", proxyToken, nil)
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Phase 1 pod get status = %d, want 200", resp.StatusCode)
	}
	if len(seenAuths) == 0 || seenAuths[0] != "Bearer "+saToken {
		t.Fatalf("upstream auth header = %v, want Bearer %s", seenAuths, saToken)
	}
	if strings.Contains(string(bodyBytes), leakSecret) {
		t.Fatalf("response was not redacted: %s", string(bodyBytes))
	}

	// Blocked Phase 1 requests: Secrets, exec, portforward, upgrades, path traversal, and writes.
	blockedPlan := []struct {
		method  string
		path    string
		headers map[string]string
	}{
		{http.MethodGet, "/api/v1/secrets", nil},
		{http.MethodGet, "/api/v1/namespaces/sre/secrets/sre-openai-secrets", nil},
		{http.MethodGet, "/api/v1/namespaces/default/../sre/secrets", nil},
		{http.MethodPost, "/api/v1/namespaces/default/pods/app/exec", nil},
		{http.MethodGet, "/api/v1/namespaces/default/pods/app/portforward", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}},
		{http.MethodPatch, "/apis/apps/v1/namespaces/tracing/deployments/app", nil},
		{http.MethodDelete, "/api/v1/namespaces/default/pods/app", nil},
	}
	for _, tc := range blockedPlan {
		r := doReq(planSrv.URL, tc.method, tc.path, proxyToken, tc.headers)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("Phase 1 %s %s status = %d, want 403", tc.method, tc.path, r.StatusCode)
		}
	}

	// Phase 2 proxy server.
	applyProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhaseApply,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: upstream.URL,
		KubeTokenFile:    tokenFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	applySrv := httptest.NewServer(applyProxy.KubeHandler())
	defer applySrv.Close()

	// Still blocked in Phase 2: Secrets, exec, force-delete, RBAC, protected namespace.
	blockedApply := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/namespaces/default/secrets"},
		{http.MethodPost, "/api/v1/namespaces/default/pods/app/exec"},
		{http.MethodDelete, "/api/v1/namespaces/tracing/pods/app?gracePeriodSeconds=0"},
		{http.MethodPatch, "/apis/rbac.authorization.k8s.io/v1/clusterroles/cluster-admin"},
		{http.MethodDelete, "/api/v1/namespaces/kube-system/pods/coredns"},
		{http.MethodDelete, "/api/v1/namespaces/sre/pods/sre-server"},
	}
	for _, tc := range blockedApply {
		r := doReq(applySrv.URL, tc.method, tc.path, proxyToken, nil)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("Phase 2 %s %s status = %d, want 403", tc.method, tc.path, r.StatusCode)
		}
	}

	// Allowed in Phase 2: workload patch, graceful pod delete, FluxCD reconcile patch.
	allowedApply := []struct {
		method string
		path   string
	}{
		{http.MethodPatch, "/apis/apps/v1/namespaces/tracing/deployments/tempo"},
		{http.MethodDelete, "/api/v1/namespaces/tracing/pods/tempo-0?gracePeriodSeconds=30"},
		{http.MethodPatch, "/apis/helm.toolkit.fluxcd.io/v2/namespaces/tracing/helmreleases/tempo"},
	}
	for _, tc := range allowedApply {
		r := doReq(applySrv.URL, tc.method, tc.path, proxyToken, nil)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Errorf("Phase 2 allowed %s %s status = %d, want 200", tc.method, tc.path, r.StatusCode)
		}
	}
}

func TestE2E_GuardrailProxyEgressAndLLM(t *testing.T) {
	const (
		proxyToken = "loopback-llm-token"
		realAPIKey = "sk-real-upstream-secret"
	)

	var seenOpenAIAuth, seenProxyHeader string
	llmUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOpenAIAuth = r.Header.Get("Authorization")
		seenProxyHeader = r.Header.Get("X-SRE-Proxy-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp-1","path":"`+r.URL.Path+`"}`)
	}))
	defer llmUpstream.Close()

	// Allowlist test proxy with synthetic DNS resolver proving DNS rebinding is blocked.
	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:              PhasePlan,
		ProxyToken:         proxyToken,
		KubeAPIServerURL:   "https://127.0.0.1:6443",
		OpenAIEndpoint:     llmUpstream.URL + "/v1",
		OpenAIAPIKey:       realAPIKey,
		AllowedEgressHosts: []string{"api.github.com", "rebind.attacker.example"},
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch strings.ToLower(host) {
			case "127.0.0.1", "localhost":
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
			case "rebind.attacker.example":
				return []net.IPAddr{{IP: net.ParseIP("10.96.0.10")}}, nil
			case "imds.attacker.example":
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
			default:
				return nil, errors.New("offline test dns")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	llmSrv := httptest.NewServer(proxy.LLMHandler())
	defer llmSrv.Close()

	// LLM handler rejects wrong token.
	req, _ := http.NewRequest(http.MethodPost, llmSrv.URL+"/v1/responses", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("LLM wrong token status = %d, want 401", resp.StatusCode)
	}

	// LLM handler swaps dummy loopback token with real OpenAI key.
	req, _ = http.NewRequest(http.MethodPost, llmSrv.URL+"/v1/responses", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+proxyToken)
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	llmBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("LLM proxy status = %d body=%s, want 200", resp.StatusCode, string(llmBody))
	}
	if seenOpenAIAuth != "Bearer "+realAPIKey {
		t.Fatalf("upstream OpenAI auth = %q, want Bearer %s", seenOpenAIAuth, realAPIKey)
	}
	if seenProxyHeader != "" {
		t.Fatalf("expected X-SRE-Proxy-Token stripped upstream, got %q", seenProxyHeader)
	}

	egressSrv := httptest.NewServer(proxy.EgressHandler())
	defer egressSrv.Close()
	egressURL, _ := url.Parse(egressSrv.URL)
	proxyClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(egressURL),
		},
		Timeout: 5 * time.Second,
	}

	// Blocked HTTP proxy requests: IMDS, RFC1918, CGNAT, non-allowlisted domain.
	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://10.0.0.1:8080/metrics",
		"http://192.168.1.1/admin",
		"http://100.64.0.5/internal",
		"http://evil-unlisted.example.com/exfil",
	} {
		r, err := proxyClient.Get(target)
		if err != nil {
			continue // transport error on CONNECT rejection is expected
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("egress proxy %s status = %d, want 403", target, r.StatusCode)
		}
	}

	// DNS-rebinding attack: host in allowlist resolves to RFC1918 or IMDS -> dial fails closed!
	for _, target := range []string{
		"http://rebind.attacker.example/steal",
		"http://imds.attacker.example/steal",
	} {
		r, err := proxyClient.Get(target)
		if err == nil {
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				t.Fatalf("DNS rebinding target %s unexpectedly succeeded", target)
			}
		}
	}

	// HTTP CONNECT directly to IMDS -> rejected with 403.
	conn, err := net.Dial("tcp", egressURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n")
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("CONNECT to IMDS returned %q, want 403", statusLine)
	}

	// Split-horizon cluster LLM/GitOps policy: allows 10.43.106.37 (ingress-nginx service) ONLY for
	// operator-configured infra hosts via infraClient, while keeping 192.168.x/IMDS/general egress blocked.
	splitProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePlan,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: "https://127.0.0.1:6443",
		OpenAIEndpoint:   "https://split-horizon-gateway.invalid/backend-api/codex",
		OpenAIAPIKey:     realAPIKey,
		GitOpsRepoURL:    "https://github.com/acme/infra.git",
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch strings.ToLower(host) {
			case "split-horizon-gateway.invalid":
				return []net.IPAddr{{IP: net.ParseIP("10.43.106.37")}}, nil
			case "evil.internal":
				return []net.IPAddr{{IP: net.ParseIP("10.42.0.55")}}, nil
			default:
				return nil, errors.New("offline test dns")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !splitProxy.isAllowedDialIP("split-horizon-gateway.invalid", net.ParseIP("10.43.106.37"), true) {
		t.Fatal("expected split-horizon cluster service IP 10.43.106.37 to be permitted for configured LLM infra host")
	}
	if !splitProxy.isAllowedDialIP("split-horizon-gateway.invalid", net.ParseIP("10.42.1.25"), true) {
		t.Fatal("expected split-horizon pod IP 10.42.1.25 to be permitted for configured LLM infra host")
	}
	if splitProxy.isAllowedDialIP("evil.internal", net.ParseIP("10.42.0.55"), true) {
		t.Fatal("expected unconfigured host evil.internal resolving to 10.42.0.55 to remain blocked")
	}
	if splitProxy.isAllowedDialIP("split-horizon-gateway.invalid", net.ParseIP("10.43.106.37"), false) {
		t.Fatal("expected general EgressHandler policy to keep blocking cluster private IP 10.43.106.37")
	}
	// Verify general HTTP egress proxy rejects non-allowlisted 10.x and IMDS direct IP calls.
	splitEgressSrv := httptest.NewServer(splitProxy.EgressHandler())
	defer splitEgressSrv.Close()
	splitEgressURL, _ := url.Parse(splitEgressSrv.URL)
	splitEgressClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(splitEgressURL)},
		Timeout:   5 * time.Second,
	}
	for _, denied := range []string{"http://10.43.106.37/v1", "http://169.254.169.254/latest/meta-data/", "http://evil.internal/metrics"} {
		r, err := splitEgressClient.Get(denied)
		if err == nil {
			_ = r.Body.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Errorf("EgressHandler %s status = %d, want 403", denied, r.StatusCode)
			}
		}
	}
	for _, blocked := range []string{"192.168.8.8", "169.254.169.254", "100.64.0.5", "127.0.0.1"} {
		if splitProxy.isAllowedDialIP("split-horizon-gateway.invalid", net.ParseIP(blocked), true) {
			t.Fatalf("expected %s to remain blocked even for trusted infra host", blocked)
		}
	}
}

func TestE2E_GuardrailProxyGitOpsAndPRWorkflow(t *testing.T) {
	const (
		proxyToken  = "loopback-gitops-token"
		gitopsToken = "ghp-real-gitops-secret"
	)

	var pushedCount, prCount int
	var lastAuth string
	upstreamGit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		if strings.Contains(r.URL.Path, "git-receive-pack") {
			pushedCount++
		}
		if r.URL.Path == "/repos/acme/infra/pulls" {
			prCount++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"html_url":"https://github.com/acme/infra/pull/42","number":42}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstreamGit.Close()

	// Phase 1: clone/fetch works WITHOUT GITOPS_TOKEN; push & PR blocked.
	planProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:              PhasePlan,
		ProxyToken:         proxyToken,
		KubeAPIServerURL:   "https://127.0.0.1:6443",
		GitOpsRepoURL:      upstreamGit.URL + "/acme/infra.git",
		GitOpsAPIBaseURL:   upstreamGit.URL,
		GitOpsBaseBranch:   "main",
		GitOpsBranchPrefix: "sre-fix/",
		GitOpsToken:        gitopsToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	planSrv := httptest.NewServer(planProxy.GitOpsHandler())
	defer planSrv.Close()

	req, _ := http.NewRequest(http.MethodGet, planSrv.URL+"/git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("x-access-token", proxyToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Phase 1 git clone/fetch status = %d, want 200", resp.StatusCode)
	}
	if lastAuth != "" {
		t.Fatalf("Phase 1 git fetch must not send GITOPS_TOKEN upstream, got %q", lastAuth)
	}

	// Optional read-only GITOPS_RO_TOKEN authenticates Phase 1 fetch for private repos,
	// while git-receive-pack and /gitops/pr remain strictly blocked.
	roProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:              PhasePlan,
		ProxyToken:         proxyToken,
		KubeAPIServerURL:   "https://127.0.0.1:6443",
		GitOpsRepoURL:      upstreamGit.URL + "/acme/private-infra.git",
		GitOpsAPIBaseURL:   upstreamGit.URL,
		GitOpsBaseBranch:   "main",
		GitOpsBranchPrefix: "sre-fix/",
		GitOpsROToken:      "ghp-ro-clone-token",
		GitOpsToken:        gitopsToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	roSrv := httptest.NewServer(roProxy.GitOpsHandler())
	defer roSrv.Close()
	req, _ = http.NewRequest(http.MethodGet, roSrv.URL+"/git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("x-access-token", proxyToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lastAuth == "" {
		t.Fatalf("Phase 1 RO token git fetch failed: status=%d lastAuth=%q", resp.StatusCode, lastAuth)
	}
	if strings.Contains(lastAuth, gitopsToken) {
		t.Fatal("Phase 1 RO git fetch must use GITOPS_RO_TOKEN, never write GITOPS_TOKEN")
	}

	req, _ = http.NewRequest(http.MethodPost, planSrv.URL+"/git/git-receive-pack", strings.NewReader("0000"))
	req.SetBasicAuth("x-access-token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Phase 1 git push status = %d, want 403", resp.StatusCode)
	}

	// Phase 2: blocks pushing to main/master; allows sre-fix/... push & PR creation.
	applyProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:              PhaseApply,
		ProxyToken:         proxyToken,
		KubeAPIServerURL:   "https://127.0.0.1:6443",
		GitOpsRepoURL:      upstreamGit.URL + "/acme/infra.git",
		GitOpsAPIBaseURL:   upstreamGit.URL,
		GitOpsBaseBranch:   "main",
		GitOpsBranchPrefix: "sre-fix/",
		GitOpsToken:        gitopsToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	applySrv := httptest.NewServer(applyProxy.GitOpsHandler())
	defer applySrv.Close()

	makePktLine := func(line string) string {
		return fmt.Sprintf("%04x%s", len(line)+4, line) + "0000"
	}

	pktMain := makePktLine(strings.Repeat("a", 40) + " " + strings.Repeat("b", 40) + " refs/heads/main\x00report-status")
	req, _ = http.NewRequest(http.MethodPost, applySrv.URL+"/git/git-receive-pack", bytes.NewBufferString(pktMain))
	req.SetBasicAuth("x-access-token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	mainDenyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || pushedCount != 0 || !strings.Contains(string(mainDenyBytes), "protected branch") {
		t.Fatalf("push to main should be forbidden as protected branch (status=%d, pushed=%d, body=%s)", resp.StatusCode, pushedCount, string(mainDenyBytes))
	}

	pktFix := makePktLine(strings.Repeat("a", 40) + " " + strings.Repeat("b", 40) + " refs/heads/sre-fix/prop-42\x00report-status")
	req, _ = http.NewRequest(http.MethodPost, applySrv.URL+"/git/git-receive-pack", bytes.NewBufferString(pktFix))
	req.SetBasicAuth("x-access-token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || pushedCount != 1 {
		t.Fatalf("push to sre-fix/prop-42 failed: status=%d pushed=%d", resp.StatusCode, pushedCount)
	}

	// PR from protected branch blocked.
	prBodyBad, _ := json.Marshal(map[string]string{"title": "Direct main PR", "head": "main", "base": "main"})
	req, _ = http.NewRequest(http.MethodPost, applySrv.URL+"/gitops/pr", bytes.NewReader(prBodyBad))
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PR from protected branch status = %d, want 403", resp.StatusCode)
	}

	// PR from sre-fix/ branch succeeds and injects real GITOPS_TOKEN.
	prBodyGood, _ := json.Marshal(map[string]string{"title": "Fix tracing port", "body": "Adds 9095", "head": "sre-fix/prop-42", "base": "main"})
	req, _ = http.NewRequest(http.MethodPost, applySrv.URL+"/gitops/pr", bytes.NewReader(prBodyGood))
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	prRespBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || prCount != 1 {
		t.Fatalf("PR creation failed: status=%d count=%d body=%s", resp.StatusCode, prCount, string(prRespBytes))
	}
	if lastAuth != "Bearer "+gitopsToken {
		t.Fatalf("PR upstream Authorization = %q, want Bearer %s", lastAuth, gitopsToken)
	}
}

func TestE2E_GuardrailProxyGitCLICloneAndPush(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	execPathOut, err := exec.Command("git", "--exec-path").CombinedOutput()
	if err != nil {
		t.Fatalf("git --exec-path failed: %v (%s)", err, string(execPathOut))
	}
	httpBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(httpBackend); err != nil {
		t.Skipf("git-http-backend not present at %s: %v", httpBackend, err)
	}

	const (
		proxyToken = "loopback-git-cli-token"
		roToken    = "ghp-private-ro-token"
		rwToken    = "ghp-private-rw-token"
	)

	tmp := t.TempDir()
	upstreamRoot := filepath.Join(tmp, "upstream")
	repoDir := filepath.Join(upstreamRoot, "acme", "infra.git")
	if err := os.MkdirAll(filepath.Dir(repoDir), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
			"GIT_TERMINAL_PROMPT=0",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
		}
		return string(out)
	}

	runGit(tmp, "init", "--bare", "--initial-branch=main", repoDir)
	runGit(repoDir, "config", "http.receivepack", "true")
	seedDir := filepath.Join(tmp, "seed")
	runGit(tmp, "clone", repoDir, seedDir)
	runGit(seedDir, "checkout", "-B", "main")
	if err := os.WriteFile(filepath.Join(seedDir, "README.md"), []byte("hello myk3s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(seedDir, "add", "README.md")
	runGit(seedDir, "commit", "-m", "init main")
	runGit(seedDir, "push", "origin", "main")

	var mu sync.Mutex
	var seenUploadAuth []string
	var seenReceiveAuth []string
	cgiHandler := &cgi.Handler{
		Path: httpBackend,
		Dir:  upstreamRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + upstreamRoot,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, ok := r.BasicAuth()
		isReceive := strings.Contains(r.URL.Path, "git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack"
		if !ok || (pass != roToken && pass != rwToken) || (isReceive && pass != rwToken) {
			w.Header().Set("WWW-Authenticate", `Basic realm="upstream"`)
			http.Error(w, "unauthorized upstream", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		if isReceive {
			seenReceiveAuth = append(seenReceiveAuth, pass)
		} else {
			seenUploadAuth = append(seenUploadAuth, pass)
		}
		mu.Unlock()
		cgiHandler.ServeHTTP(w, r)
	}))
	defer upstream.Close()

	// Phase 1: real `git clone` against guardrail-proxy using only ProxyToken in URL.
	planProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:              PhasePlan,
		ProxyToken:         proxyToken,
		KubeAPIServerURL:   "https://127.0.0.1:6443",
		GitOpsRepoURL:      upstream.URL + "/acme/infra.git",
		GitOpsAPIBaseURL:   upstream.URL,
		GitOpsBaseBranch:   "main",
		GitOpsBranchPrefix: "sre-fix/",
		GitOpsROToken:      roToken,
		GitOpsToken:        rwToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	planSrv := httptest.NewServer(planProxy.GitOpsHandler())
	defer planSrv.Close()

	// Pre-create an empty directory to mirror Kubernetes emptyDir mount at /workspace/gitops.
	cloneDir := filepath.Join(tmp, "workspace-gitops")
	if err := os.MkdirAll(cloneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	planRemoteURL := strings.Replace(planSrv.URL, "http://", fmt.Sprintf("http://x-access-token:%s@", proxyToken), 1) + "/git/"
	runGit(tmp, "clone", "--depth=1", "--branch", "main", planRemoteURL, cloneDir)
	gotReadme, err := os.ReadFile(filepath.Join(cloneDir, "README.md"))
	if err != nil || string(gotReadme) != "hello myk3s\n" {
		t.Fatalf("cloned README.md = %q, err=%v", string(gotReadme), err)
	}

	mu.Lock()
	if len(seenUploadAuth) == 0 {
		mu.Unlock()
		t.Fatal("expected Phase 1 clone to authenticate upstream with GITOPS_RO_TOKEN")
	}
	for _, tok := range seenUploadAuth {
		if tok != roToken {
			mu.Unlock()
			t.Fatalf("Phase 1 upstream token = %q, want %q", tok, roToken)
		}
	}
	mu.Unlock()

	// Phase 2: `git push` to sre-fix/ branch succeeds via proxy challenge/auth, while main is blocked.
	applyProxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:              PhaseApply,
		ProxyToken:         proxyToken,
		KubeAPIServerURL:   "https://127.0.0.1:6443",
		GitOpsRepoURL:      upstream.URL + "/acme/infra.git",
		GitOpsAPIBaseURL:   upstream.URL,
		GitOpsBaseBranch:   "main",
		GitOpsBranchPrefix: "sre-fix/",
		GitOpsROToken:      roToken,
		GitOpsToken:        rwToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	applySrv := httptest.NewServer(applyProxy.GitOpsHandler())
	defer applySrv.Close()

	applyRemoteURL := strings.Replace(applySrv.URL, "http://", fmt.Sprintf("http://x-access-token:%s@", proxyToken), 1) + "/git/"
	runGit(cloneDir, "checkout", "-b", "sre-fix/test-git-cli")
	if err := os.WriteFile(filepath.Join(cloneDir, "FIX.md"), []byte("patched\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(cloneDir, "add", "FIX.md")
	runGit(cloneDir, "commit", "-m", "sre fix commit")

	mainPushCmd := exec.Command("git", "push", applyRemoteURL, "HEAD:refs/heads/main")
	mainPushCmd.Dir = cloneDir
	mainPushCmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := mainPushCmd.CombinedOutput(); err == nil {
		t.Fatalf("push to protected main branch unexpectedly succeeded: %s", string(out))
	}

	runGit(cloneDir, "push", applyRemoteURL, "HEAD:refs/heads/sre-fix/test-git-cli")
	branchCheck := runGit(repoDir, "rev-parse", "--verify", "refs/heads/sre-fix/test-git-cli")
	if strings.TrimSpace(branchCheck) == "" {
		t.Fatal("expected pushed branch sre-fix/test-git-cli in upstream bare repo")
	}
	mu.Lock()
	if len(seenReceiveAuth) == 0 || seenReceiveAuth[0] != rwToken {
		mu.Unlock()
		t.Fatalf("Phase 2 receive-pack upstream auth = %v, want [%s]", seenReceiveAuth, rwToken)
	}
	mu.Unlock()
}

func TestE2E_CreateSolutionWithGuidance(t *testing.T) {
	client := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
	)
	var capturedPrompt string
	client.PrependReactor("create", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
		cm := action.(k8stesting.CreateAction).GetObject().(*corev1.ConfigMap)
		capturedPrompt = cm.Data[promptFileName]
		return false, nil, nil
	})
	client.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		job := action.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
		job.Status.Succeeded = 1
		_ = client.Tracker().Add(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      job.Name + "-pod",
				Namespace: job.Namespace,
				Labels:    map[string]string{"job-name": job.Name},
			},
		})
		return false, nil, nil
	})

	runner := NewK8sJobRunner(client, Config{
		Enabled:          true,
		Namespace:        "sre",
		RuntimeClassName: RuntimeAuto,
		GitOpsRepoURL:    "https://github.com/example/gitops.git",
		Timeout:          30 * time.Second,
	})
	runner.pollInterval = 5 * time.Millisecond
	runner.logFetcher = func(_ context.Context, _, _, _ string) (string, error) {
		return `{"summary":"Use HPA maxReplicas=6 instead of manual scale","root_cause":"Burst CPU throttling","remediation_plan":"Patch HPA via GitOps","action_type":"GitOpsPR","gitops_patch":"apps/api/hpa.yaml: maxReplicas=6","verification_plan":"Check HPA status","rollback_plan":"Revert PR","confidence_score":0.91}`, nil
	}

	sol, err := CreateSolutionWithGuidance(context.Background(), runner, SolutionRequest{
		Issue: &scanner.Issue{
			ID:        "issue-hpa-1",
			Namespace: "default",
			Kind:      "Deployment",
			Name:      "api",
			Summary:   "High CPU throttling",
		},
		UserGuidance:    "Do not manually scale replicas; use HPA via GitOps PR instead.",
		PreviousSummary: "Manual kubectl scale deployment/api --replicas=5",
		Revision:        2,
	})
	if err != nil {
		t.Fatalf("CreateSolutionWithGuidance error = %v", err)
	}
	if !strings.Contains(capturedPrompt, "Do not manually scale replicas") {
		t.Fatalf("prompt missing operator guidance: %s", capturedPrompt)
	}
	if sol.SandboxRuntime != "gvisor" {
		t.Fatalf("sol.SandboxRuntime = %q, want gvisor", sol.SandboxRuntime)
	}
}

func TestK8sJobRunnerAttachesPromptConfigMapOwnerAndRetainsAcrossJobTTL(t *testing.T) {
	client := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
	)
	client.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		job := action.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
		job.UID = "uid-solver-job-123"
		job.Status.Succeeded = 1
		_ = client.Tracker().Add(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      job.Name + "-pod",
				Namespace: job.Namespace,
				Labels:    map[string]string{"job-name": job.Name},
			},
		})
		return false, nil, nil
	})

	runner := NewK8sJobRunner(client, Config{
		Enabled:          true,
		Namespace:        "sre",
		RuntimeClassName: RuntimeAuto,
		Timeout:          30 * time.Second,
	})
	runner.pollInterval = 5 * time.Millisecond
	runner.logFetcher = func(_ context.Context, _, _, _ string) (string, error) {
		return `{"summary":"Fix probe","root_cause":"Bad port","remediation_plan":"Patch port","action_type":"GitOpsPR","gitops_patch":"port: 8080","verification_plan":"curl /healthz","rollback_plan":"revert","confidence_score":0.9}`, nil
	}

	sol, err := CreateSolutionWithGuidance(context.Background(), runner, SolutionRequest{
		Issue: &scanner.Issue{ID: "iss-1", Namespace: "default", Kind: "Pod", Name: "web", Summary: "Unhealthy"},
	})
	if err != nil {
		t.Fatalf("CreateSolutionWithGuidance error = %v", err)
	}

	cm, err := client.CoreV1().ConfigMaps("sre").Get(context.Background(), sol.JobName+"-prompt", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected prompt ConfigMap %s-prompt to remain owned by finished Job: %v", sol.JobName, err)
	}
	if len(cm.OwnerReferences) != 1 || cm.OwnerReferences[0].Kind != "Job" || cm.OwnerReferences[0].Name != sol.JobName || cm.OwnerReferences[0].UID != "uid-solver-job-123" {
		t.Fatalf("unexpected ConfigMap OwnerReferences = %#v", cm.OwnerReferences)
	}
}

func TestK8sJobRunnerDeletesPromptConfigMapOnJobCreateError(t *testing.T) {
	client := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
	)
	client.PrependReactor("create", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("simulated job quota exceeded")
	})

	runner := NewK8sJobRunner(client, Config{
		Enabled:          true,
		Namespace:        "sre",
		RuntimeClassName: RuntimeAuto,
		Timeout:          30 * time.Second,
	})
	if _, err := CreateSolutionWithGuidance(context.Background(), runner, SolutionRequest{
		Issue: &scanner.Issue{ID: "iss-fail-1", Namespace: "default", Kind: "Pod", Name: "web", Summary: "Unhealthy"},
	}); err == nil {
		t.Fatal("expected job creation error")
	}

	cms, err := client.CoreV1().ConfigMaps("sre").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list configmaps: %v", err)
	}
	if len(cms.Items) != 0 {
		t.Fatalf("expected prompt ConfigMap cleanup on Job creation failure, remaining=%d", len(cms.Items))
	}
}

func TestRunGuardrailProxyHealthcheck(t *testing.T) {
	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePlan,
		ProxyToken:       "hc-token",
		KubeAPIServerURL: "https://127.0.0.1:6443",
	})
	if err != nil {
		t.Fatalf("NewGuardrailProxy() error = %v", err)
	}
	srv := httptest.NewServer(proxy.KubeHandler())
	defer srv.Close()

	if err := RunGuardrailProxyHealthcheck(context.Background(), srv.URL+"/healthz"); err != nil {
		t.Fatalf("RunGuardrailProxyHealthcheck(200) error = %v", err)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	if err := RunGuardrailProxyHealthcheck(context.Background(), unhealthy.URL+"/healthz"); err == nil {
		t.Fatal("expected RunGuardrailProxyHealthcheck(503) to fail")
	}

	if err := RunGuardrailProxyHealthcheck(context.Background(), "ftp://127.0.0.1:18080/healthz"); err == nil {
		t.Fatal("expected invalid scheme to fail")
	}
}

func reserveLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestE2E_GuardrailProxyStartSupportsTLSAndHTTPHealthcheck(t *testing.T) {
	const (
		proxyToken = "tls-loopback-proxy-token"
		saToken    = "real-kube-sa-token"
	)

	var (
		mu        sync.Mutex
		seenAuths []string
	)
	kubeUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api":
			_, _ = io.WriteString(w, `{"kind":"APIVersions","versions":["v1"]}`)
		case "/apis":
			_, _ = io.WriteString(w, `{"kind":"APIGroupList","apiVersion":"v1","groups":[]}`)
		case "/api/v1":
			_, _ = io.WriteString(w, `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list"]},{"name":"secrets","namespaced":true,"kind":"Secret","verbs":["get","list"]}]}`)
		default:
			_, _ = io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[]}`)
		}
	}))
	defer kubeUpstream.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(saToken), 0o600); err != nil {
		t.Fatal(err)
	}

	kubeAddr := reserveLoopbackPort(t)
	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:               PhasePlan,
		ProxyToken:          proxyToken,
		KubeBindAddr:        kubeAddr,
		LLMBindAddr:         reserveLoopbackPort(t),
		GitOpsBindAddr:      reserveLoopbackPort(t),
		EgressBindAddr:      reserveLoopbackPort(t),
		KubeAPIServerURL:    kubeUpstream.URL,
		KubeTokenFile:       tokenFile,
		KubeInsecureSkipTLS: true,
	})
	if err != nil {
		t.Fatalf("NewGuardrailProxy() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- proxy.Start(ctx)
	}()

	// Wait for plain-HTTP healthcheck (used by kubelet Exec probe).
	httpHealthURL := "http://" + kubeAddr + "/healthz"
	var hcErr error
	for i := 0; i < 40; i++ {
		hcErr = RunGuardrailProxyHealthcheck(context.Background(), httpHealthURL)
		if hcErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if hcErr != nil {
		t.Fatalf("plain HTTP healthcheck against peekTLSListener failed: %v", hcErr)
	}

	// Verify HTTPS request with Bearer token succeeds through the exact same port.
	tlsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+kubeAddr+"/api/v1/namespaces/default/pods", nil)
	req.Header.Set("Authorization", "Bearer "+proxyToken)
	resp, err := tlsClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request to GuardrailProxy kube listener failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS GET pods status = %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	gotAuths := append([]string(nil), seenAuths...)
	mu.Unlock()
	if len(gotAuths) == 0 || gotAuths[0] != "Bearer "+saToken {
		t.Fatalf("upstream Kube API auth = %v, want Bearer %s", gotAuths, saToken)
	}

	// Verify real `kubectl` sends Bearer token over https://127.0.0.1:<port> generated by sre-sandbox-init.sh.
	if kubectlBin, lookErr := exec.LookPath("kubectl"); lookErr == nil {
		repoRoot, _ := filepath.Abs(filepath.Join("..", ".."))
		initScript := filepath.Join(repoRoot, "deploy", "sandbox", "sre-sandbox-init.sh")
		homeDir := t.TempDir()
		initCmd := exec.Command("sh", initScript)
		initCmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + homeDir,
			"CODEX_HOME=" + filepath.Join(homeDir, ".codex"),
			"SRE_KUBE_PROXY_URL=https://" + kubeAddr,
			"SRE_PROXY_TOKEN=" + proxyToken,
		}
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("sre-sandbox-init.sh failed: %v\n%s", err, string(out))
		}
		kubeconfigPath := filepath.Join(homeDir, ".kube", "config")
		getCmd := exec.Command(kubectlBin, "--kubeconfig", kubeconfigPath, "--request-timeout=5s", "get", "pods", "-n", "default")
		if out, err := getCmd.CombinedOutput(); err != nil {
			t.Fatalf("real kubectl get pods over HTTPS guardrail proxy failed: %v\n%s", err, string(out))
		}
		secCmd := exec.Command(kubectlBin, "--kubeconfig", kubeconfigPath, "--request-timeout=5s", "get", "secrets", "-n", "default")
		if out, err := secCmd.CombinedOutput(); err == nil {
			t.Fatalf("expected kubectl get secrets to fail closed (403), succeeded:\n%s", string(out))
		}
		mu.Lock()
		allAuths := append([]string(nil), seenAuths...)
		mu.Unlock()
		if len(allAuths) < 2 {
			t.Fatalf("expected kubectl requests to reach upstream via GuardrailProxy, saw %d", len(allAuths))
		}
		for i, a := range allAuths {
			if a != "Bearer "+saToken {
				t.Fatalf("upstream auth %d = %q, want Bearer %s", i, a, saToken)
			}
		}
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("proxy.Start() shutdown error = %v", err)
	}
}
