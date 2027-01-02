package legacyserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/kubebee-com/sre/pkg/identity"
	"github.com/kubebee-com/sre/pkg/maintenance"
	maintkube "github.com/kubebee-com/sre/pkg/maintenance/kube"
)

func maintenanceRequest(h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.20:4321"
	if body != "" || method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func newTestKubeMaintenanceCluster(t *testing.T, vaultSealed bool) (*httptest.Server, kubernetes.Interface, func() int) {
	t.Helper()

	var (
		mu             sync.Mutex
		nonReadMethods int
	)

	nodesList := corev1.NodeList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
		Items: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name: "sjc-1-1",
					Annotations: map[string]string{
						maintkube.KubebeeRebootRequiredAnnotation: "true",
					},
				},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{
						{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
					},
					NodeInfo: corev1.NodeSystemInfo{
						KubeletVersion: "v1.35.6+k3s1",
						OSImage:        "Ubuntu 24.04.2 LTS",
						KernelVersion:  "6.8.0-55-generic",
					},
				},
			},
		},
	}

	kuredDS := appsv1.DaemonSet{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DaemonSet"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kured",
			Namespace: "kube-system",
		},
		Status: appsv1.DaemonSetStatus{
			DesiredNumberScheduled: 1,
			NumberReady:            1,
		},
	}

	vaultReady := corev1.ConditionTrue
	vaultLabels := map[string]string{"app.kubernetes.io/name": "vault", "vault-sealed": "false"}
	if vaultSealed {
		vaultReady = corev1.ConditionFalse
		vaultLabels["vault-sealed"] = "true"
	}
	vaultPods := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "vault-0",
					Namespace: "vault",
					Labels:    vaultLabels,
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: vaultReady}},
				},
			},
		},
	}

	longhornPods := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "longhorn-manager-abc",
					Namespace: "longhorn-system",
					Labels:    map[string]string{"app": "longhorn-manager"},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "instance-manager-1",
					Namespace: "longhorn-system",
					Labels:    map[string]string{"longhorn.io/component": "instance-manager"},
				},
				Spec: corev1.PodSpec{NodeName: "sjc-1-1"},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
		},
	}

	cnpgPods := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pg-main-1",
					Namespace: "database",
					Labels: map[string]string{
						"cnpg.io/cluster":      "pg-main",
						"cnpg.io/instanceRole": "primary",
					},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
		},
	}

	kubeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mu.Lock()
			nonReadMethods++
			mu.Unlock()
			http.Error(w, "write methods forbidden", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(nodesList)
		case "/apis/apps/v1/namespaces/kube-system/daemonsets/kured":
			_ = json.NewEncoder(w).Encode(kuredDS)
		case "/api/v1/namespaces/vault/pods":
			_ = json.NewEncoder(w).Encode(vaultPods)
		case "/api/v1/namespaces/longhorn-system/pods":
			_ = json.NewEncoder(w).Encode(longhornPods)
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(cnpgPods)
		default:
			http.NotFound(w, r)
		}
	}))

	client, err := kubernetes.NewForConfig(&rest.Config{
		Host:          kubeServer.URL,
		ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	if err != nil {
		kubeServer.Close()
		t.Fatalf("kubernetes.NewForConfig() error = %v", err)
	}

	return kubeServer, client, func() int {
		mu.Lock()
		defer mu.Unlock()
		return nonReadMethods
	}
}

func TestMaintenanceRoutesRequireAuthAndReturn503WhenUnconfigured(t *testing.T) {
	s := NewServer(0, nil, nil, nil, nil, ServerOptions{APIToken: testAPIToken})
	h := testHandler(t, s)

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/maintenance/status", ""},
		{http.MethodGet, "/api/v1/maintenance/settings", ""},
		{http.MethodPost, "/api/v1/maintenance/settings", `{}`},
		{http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", `{}`},
	} {
		rr := maintenanceRequest(h, tc.method, tc.path, tc.body, "")
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauthenticated: got %d want 401 body=%s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
		if rr.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("%s %s missing Bearer challenge", tc.method, tc.path)
		}
	}

	// Spoofed identity header must be rejected with 400.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/maintenance/status", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	req.Header.Set("X-User-Email", "spoof@example.com")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("spoofed X-User-Email: got %d want 400", rr.Code)
	}

	// Authenticated calls when Maintenance service is nil return 503.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/maintenance/status", ""},
		{http.MethodGet, "/api/v1/maintenance/settings", ""},
		{http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", `{}`},
	} {
		rr := maintenanceRequest(h, tc.method, tc.path, tc.body, testAPIToken)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s unconfigured: got %d want 503 body=%s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// Disallowed HTTP methods return 405.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/maintenance/status"},
		{http.MethodPut, "/api/v1/maintenance/settings"},
		{http.MethodDelete, "/api/v1/maintenance/settings"},
	} {
		rr := maintenanceRequest(h, tc.method, tc.path, "", testAPIToken)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s: got %d want 405 body=%s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}
}

func TestMaintenanceEndpointsEndToEndWithLiveCollectorAndGitOps(t *testing.T) {
	const initialYAML = `# Cluster GitOps configuration
cluster:
  system:
    timezone: "America/Los_Angeles"
  k3s:
    version: v1.35.6+k3s1
`
	var (
		mu           sync.Mutex
		filesByRef   = map[string]string{"main": initialYAML}
		shaByRef     = map[string]string{"main": "sha-main-1"}
		branchExists = map[string]bool{"main": true}
		writeCount   = 0
		prNumber     = 0
		lastPRBody   = ""
		forceStale   = false
	)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-gitops-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			ref := r.URL.Query().Get("ref")
			content, ok := filesByRef[ref]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":      shaByRef[ref],
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "head-main"}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/myk3s/git/ref/heads/"):
			branch := strings.TrimPrefix(r.URL.Path, "/repos/acme/myk3s/git/ref/heads/")
			if !branchExists[branch] {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "head-branch"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/git/refs":
			writeCount++
			var body struct {
				Ref string `json:"ref"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			b := strings.TrimPrefix(body.Ref, "refs/heads/")
			branchExists[b] = true
			filesByRef[b] = filesByRef["main"]
			shaByRef[b] = shaByRef["main"]
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": body.Ref})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			if forceStale {
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			writeCount++
			var body struct {
				Content string `json:"content"`
				Branch  string `json:"branch"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := base64.StdEncoding.DecodeString(body.Content)
			filesByRef[body.Branch] = string(raw)
			shaByRef[body.Branch] = "sha-branch-2"
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]string{"sha": "commit-xyz"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/pulls":
			if prNumber == 0 {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"number":   prNumber,
				"state":    "open",
				"html_url": "https://github.com/acme/myk3s/pull/12",
				"head":     map[string]string{"ref": "sre-fix/auto-maintenance-settings"},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/pulls":
			writeCount++
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastPRBody = body.Body
			prNumber = 12
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   12,
				"state":    "open",
				"html_url": "https://github.com/acme/myk3s/pull/12",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/myk3s/pulls/12":
			writeCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 12, "state": "open"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghServer.Close()

	alertServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer alertServer.Close()

	kubeServer, kubeClient, nonReadMethods := newTestKubeMaintenanceCluster(t, false)
	defer kubeServer.Close()

	fixedNow := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)
	collector, err := maintkube.NewCollector(kubeClient, maintkube.Options{
		Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("maintkube.NewCollector() error = %v", err)
	}

	maintSvc, err := maintenance.NewServiceFromConfig(maintenance.Config{
		RepoURL:         "https://github.com/acme/myk3s.git",
		APIBaseURL:      ghServer.URL,
		BaseBranch:      "main",
		BranchPrefix:    "sre-fix/",
		ConfigPath:      "data/configs/cluster.yml",
		Token:           "test-gitops-token",
		AlertmanagerURL: alertServer.URL,
	}, collector, ghServer.Client())
	if err != nil {
		t.Fatalf("NewServiceFromConfig() error = %v", err)
	}
	maintSvc.Now = func() time.Time { return fixedNow }

	s := NewServer(0, nil, nil, nil, nil, ServerOptions{
		APIToken:         testAPIToken,
		Maintenance:      maintSvc,
		RedactionSecrets: []string{"test-gitops-token"},
	})
	if s.MaintenanceService() != maintSvc {
		t.Fatal("MaintenanceService() accessor mismatch")
	}
	h := testHandler(t, s)

	// 1. GET /api/v1/maintenance/status returns live collector data + all 5 safety gates passing.
	rr := maintenanceRequest(h, http.MethodGet, "/api/v1/maintenance/status", "", testAPIToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET status: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "test-gitops-token") {
		t.Fatal("status response leaked gitops token")
	}
	var statusResp maintenance.StatusSnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if !statusResp.Readiness.ReadyForMaintenance || statusResp.Readiness.Status != maintenance.ReadinessReady {
		t.Fatalf("expected ready status, got %+v", statusResp.Readiness)
	}
	if len(statusResp.SafetyGates) != 5 {
		t.Fatalf("expected 5 safety gates, got %d", len(statusResp.SafetyGates))
	}
	if len(statusResp.Nodes) != 1 || statusResp.Nodes[0].Name != "sjc-1-1" || !statusResp.Nodes[0].RebootRequired {
		t.Fatalf("unexpected nodes from live collector: %+v", statusResp.Nodes)
	}
	if statusResp.Kured.NodesPendingReboot != 1 || !statusResp.Kured.DaemonSetPresent {
		t.Fatalf("unexpected kured status: %+v", statusResp.Kured)
	}
	if statusResp.Sources.Kubernetes != maintenance.SourceOK ||
		statusResp.Sources.Alertmanager != maintenance.SourceOK ||
		statusResp.Sources.GitOps != maintenance.SourceOK {
		t.Fatalf("unexpected source statuses: %+v", statusResp.Sources)
	}
	if nonReadMethods() != 0 {
		t.Fatalf("collector issued %d non-GET requests to Kubernetes", nonReadMethods())
	}

	// 2. GET /api/v1/maintenance/settings returns canonical schema + defaults + GitOps source metadata.
	rr = maintenanceRequest(h, http.MethodGet, "/api/v1/maintenance/settings", "", testAPIToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET settings: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	var settingsResp maintenance.SettingsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &settingsResp); err != nil {
		t.Fatalf("decode settings response: %v", err)
	}
	if settingsResp.Schema.ConfigPath != "data/configs/cluster.yml" ||
		settingsResp.Source.ConfiguredK3sVersion != "v1.35.6+k3s1" ||
		settingsResp.Source.FileSHA != "sha-main-1" ||
		settingsResp.Source.Configured {
		t.Fatalf("unexpected settings response: %+v", settingsResp)
	}

	// 3. POST without JSON Content-Type is rejected with 415.
	desired := maintenance.DefaultSettings()
	desired.OSUpdates.RebootDays = []string{"su", "we"}
	desired.K3sUpgrade.Channel = maintenance.ChannelPatch
	desired.K3sUpgrade.ApprovalMode = maintenance.ApprovalModePatchCVE
	directPayload, _ := json.Marshal(desired)

	badCTReq := httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", bytes.NewReader(directPayload))
	badCTReq.Header.Set("Authorization", "Bearer "+testAPIToken)
	badCTReq.Header.Set("Content-Type", "text/plain")
	badCTRec := httptest.NewRecorder()
	h.ServeHTTP(badCTRec, badCTReq)
	if badCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("POST text/plain: got %d want 415", badCTRec.Code)
	}

	// 4. POST /api/v1/maintenance/settings?dry_run=true returns 200 + diff and makes ZERO GitHub writes.
	rr = maintenanceRequest(h, http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", string(directPayload), testAPIToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST dry_run: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	var dryResp maintenance.UpdateSettingsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &dryResp); err != nil {
		t.Fatalf("decode dry-run response: %v", err)
	}
	if !dryResp.DryRun || !dryResp.Changed || dryResp.PR != nil || !strings.Contains(dryResp.Diff, "+  auto_maintenance:") {
		t.Fatalf("unexpected dry-run response: %+v", dryResp)
	}
	mu.Lock()
	wc := writeCount
	mu.Unlock()
	if wc != 0 {
		t.Fatalf("dry-run caused %d GitHub write calls; want 0", wc)
	}

	// 5. Validation errors return 400 with structured validation_errors; bad JSON/unknown fields/duplicate keys/bad dry_run return 400.
	invalid := desired
	invalid.K3sUpgrade.Concurrency = 99
	invalid.OSUpdates.TimeZone = "Invalid/Zone"
	invalidPayload, _ := json.Marshal(map[string]any{"settings": invalid})
	rr = maintenanceRequest(h, http.MethodPost, "/api/v1/maintenance/settings", string(invalidPayload), testAPIToken)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings: got %d want 400 body=%s", rr.Code, rr.Body.String())
	}
	var valErrResp struct {
		Error            string                   `json:"error"`
		ValidationErrors []maintenance.FieldError `json:"validation_errors"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &valErrResp); err != nil || len(valErrResp.ValidationErrors) < 2 {
		t.Fatalf("expected >=2 validation_errors, got %s", rr.Body.String())
	}

	for _, tc := range []struct {
		name string
		path string
		body string
		want int
	}{
		{"unknown field", "/api/v1/maintenance/settings", `{"unknown_field":true}`, http.StatusBadRequest},
		{"duplicate key", "/api/v1/maintenance/settings", `{"dry_run":true,"dry_run":false}`, http.StatusBadRequest},
		{"bad dry_run bool", "/api/v1/maintenance/settings?dry_run=maybe", string(directPayload), http.StatusBadRequest},
		{"repeated dry_run param", "/api/v1/maintenance/settings?dry_run=true&dry_run=false", string(directPayload), http.StatusBadRequest},
		{"oversized body", "/api/v1/maintenance/settings", `{"commit_message":"` + strings.Repeat("a", 70000) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		rr = maintenanceRequest(h, http.MethodPost, tc.path, tc.body, testAPIToken)
		if rr.Code != tc.want {
			t.Fatalf("%s: got %d want %d body=%s", tc.name, rr.Code, tc.want, rr.Body.String())
		}
	}

	// 6. Live POST opens PR #12 -> 201 Created, and records authenticated actor in PR body.
	wrappedPayload, _ := json.Marshal(maintenance.UpdateSettingsRequest{
		Settings:      desired,
		CommitMessage: "chore(maintenance): enable weekly patch upgrades",
	})
	rr = maintenanceRequest(h, http.MethodPost, "/api/v1/maintenance/settings", string(wrappedPayload), testAPIToken)
	if rr.Code != http.StatusCreated {
		t.Fatalf("live POST: got %d want 201 body=%s", rr.Code, rr.Body.String())
	}
	var liveResp maintenance.UpdateSettingsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &liveResp); err != nil {
		t.Fatalf("decode live response: %v", err)
	}
	if liveResp.DryRun || !liveResp.Changed || liveResp.PR == nil || liveResp.PR.Number != 12 || liveResp.PR.Updated {
		t.Fatalf("unexpected live PR response: %+v", liveResp)
	}
	mu.Lock()
	prBody := lastPRBody
	mu.Unlock()
	if !strings.Contains(prBody, authenticatedActor) {
		t.Fatalf("expected PR body to mention actor %q, got %q", authenticatedActor, prBody)
	}

	// 7. Subsequent POST updates existing PR #12 -> 200 OK with updated=true.
	rr = maintenanceRequest(h, http.MethodPost, "/api/v1/maintenance/settings", string(wrappedPayload), testAPIToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("second live POST: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	var secondResp maintenance.UpdateSettingsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &secondResp); err != nil {
		t.Fatalf("decode second response: %v", err)
	}
	if secondResp.PR == nil || !secondResp.PR.Updated {
		t.Fatalf("expected updated PR response, got %+v", secondResp)
	}

	// 8. Upstream SHA conflict -> 409 Conflict.
	mu.Lock()
	forceStale = true
	mu.Unlock()
	rr = maintenanceRequest(h, http.MethodPost, "/api/v1/maintenance/settings", string(wrappedPayload), testAPIToken)
	if rr.Code != http.StatusConflict {
		t.Fatalf("stale SHA conflict: got %d want 409 body=%s", rr.Code, rr.Body.String())
	}
}

func TestMaintenanceStatusBlockedWhenVaultSealedAndReadOnlyWithoutGitOps(t *testing.T) {
	kubeServer, kubeClient, _ := newTestKubeMaintenanceCluster(t, true)
	defer kubeServer.Close()

	collector, err := maintkube.NewCollector(kubeClient, maintkube.Options{})
	if err != nil {
		t.Fatalf("maintkube.NewCollector() error = %v", err)
	}
	maintSvc, err := maintenance.NewServiceFromConfig(maintenance.Config{}, collector, nil)
	if err != nil {
		t.Fatalf("NewServiceFromConfig() error = %v", err)
	}

	h := testHandler(t, NewServer(0, nil, nil, nil, nil, ServerOptions{
		APIToken:    testAPIToken,
		Maintenance: maintSvc,
	}))

	rr := maintenanceRequest(h, http.MethodGet, "/api/v1/maintenance/status", "", testAPIToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET status (read-only mode): got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	var statusResp maintenance.StatusSnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if statusResp.Readiness.ReadyForMaintenance || statusResp.Readiness.Status != maintenance.ReadinessBlocked {
		t.Fatalf("expected blocked status when Vault is sealed, got %+v", statusResp.Readiness)
	}
	if statusResp.Sources.GitOps != maintenance.SourceUnconfigured {
		t.Fatalf("expected unconfigured gitops source, got %+v", statusResp.Sources)
	}

	// GET settings returns defaults when GitOps is unconfigured.
	rr = maintenanceRequest(h, http.MethodGet, "/api/v1/maintenance/settings", "", testAPIToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET settings without GitOps: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}

	// POST settings fails closed with 503 when GitOps is unconfigured.
	payload, _ := json.Marshal(maintenance.DefaultSettings())
	rr = maintenanceRequest(h, http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", string(payload), testAPIToken)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST settings without GitOps: got %d want 503 body=%s", rr.Code, rr.Body.String())
	}
}

func TestMaintenanceEndpointsOIDCSessionCookieAuthAndActorAttribution(t *testing.T) {
	const initialYAML = "cluster:\n  k3s:\n    version: v1.35.6+k3s1\n"

	var (
		mu         sync.Mutex
		lastPRBody string
		writeCount int
	)
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":      "sha-oidc-1",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(initialYAML)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/pulls":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "head-main"}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/myk3s/git/ref/heads/"):
			http.Error(w, "not found", http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/git/refs":
			writeCount++
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ref":"refs/heads/sre-fix/auto-maintenance-settings"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			writeCount++
			_, _ = w.Write([]byte(`{"commit":{"sha":"commit-oidc"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/pulls":
			writeCount++
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastPRBody = body.Body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   21,
				"state":    "open",
				"html_url": "https://github.com/acme/myk3s/pull/21",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghServer.Close()

	kubeServer, kubeClient, _ := newTestKubeMaintenanceCluster(t, false)
	defer kubeServer.Close()

	collector, err := maintkube.NewCollector(kubeClient, maintkube.Options{})
	if err != nil {
		t.Fatal(err)
	}
	maintSvc, err := maintenance.NewServiceFromConfig(maintenance.Config{
		RepoURL:    "https://github.com/acme/myk3s.git",
		APIBaseURL: ghServer.URL,
		Token:      "oidc-gitops-tok",
	}, collector, ghServer.Client())
	if err != nil {
		t.Fatal(err)
	}

	s := NewServer(0, nil, nil, nil, nil, ServerOptions{
		APIToken:       testAPIToken,
		AllowedOrigins: []string{"https://sre.kubeb.com"},
		Maintenance:    maintSvc,
	})
	s.oidcAuth = &oidcAuthenticator{
		publicURL: "https://sre.kubeb.com",
		sessions: map[string]browserSession{
			"valid-oidc-session": {
				principal: identity.Principal{
					ID:                "user-123",
					Issuer:            "https://sso.kubeb.com/realms/infra",
					Email:             "operator@kubeb.com",
					PreferredUsername: "operator",
				},
				expires: time.Now().Add(time.Hour),
			},
			"expired-oidc-session": {
				principal: identity.Principal{
					ID:     "user-expired",
					Issuer: "https://sso.kubeb.com/realms/infra",
					Email:  "expired@kubeb.com",
				},
				expires: time.Now().Add(-time.Minute),
			},
		},
	}
	h := testHandler(t, s)

	doCookieReq := func(method, path, body, sessionID, contentType, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.30:5555"
		if sessionID != "" {
			req.AddCookie(&http.Cookie{Name: "sre-session", Value: sessionID})
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Expired or unknown OIDC cookie must be rejected with 401.
	if rr := doCookieReq(http.MethodGet, "/api/v1/maintenance/status", "", "expired-oidc-session", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expired OIDC session: got %d want 401", rr.Code)
	}
	if rr := doCookieReq(http.MethodGet, "/api/v1/maintenance/settings", "", "unknown-session", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unknown OIDC session: got %d want 401", rr.Code)
	}

	// Untrusted cross-origin preflight is rejected with 403.
	if rr := doCookieReq(http.MethodOptions, "/api/v1/maintenance/settings", "", "valid-oidc-session", "", "https://evil.example"); rr.Code != http.StatusForbidden {
		t.Fatalf("untrusted CORS preflight: got %d want 403", rr.Code)
	}

	// Non-JSON form POST with OIDC cookie is rejected with 415 (blocks form CSRF).
	if rr := doCookieReq(http.MethodPost, "/api/v1/maintenance/settings", "a=1", "valid-oidc-session", "application/x-www-form-urlencoded", ""); rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form POST with OIDC cookie: got %d want 415", rr.Code)
	}

	// Valid OIDC cookie accesses status, settings, dry-run, and creates PR attributed to operator@kubeb.com.
	if rr := doCookieReq(http.MethodGet, "/api/v1/maintenance/status", "", "valid-oidc-session", "", ""); rr.Code != http.StatusOK {
		t.Fatalf("OIDC GET status: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	if rr := doCookieReq(http.MethodGet, "/api/v1/maintenance/settings", "", "valid-oidc-session", "", ""); rr.Code != http.StatusOK {
		t.Fatalf("OIDC GET settings: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}

	payload, _ := json.Marshal(maintenance.UpdateSettingsRequest{Settings: maintenance.DefaultSettings()})
	if rr := doCookieReq(http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", string(payload), "valid-oidc-session", "application/json", "https://sre.kubeb.com"); rr.Code != http.StatusOK {
		t.Fatalf("OIDC POST dry-run: got %d want 200 body=%s", rr.Code, rr.Body.String())
	}
	mu.Lock()
	if writeCount != 0 {
		mu.Unlock()
		t.Fatalf("OIDC dry-run triggered %d GitHub writes; want 0", writeCount)
	}
	mu.Unlock()

	rr := doCookieReq(http.MethodPost, "/api/v1/maintenance/settings", string(payload), "valid-oidc-session", "application/json", "https://sre.kubeb.com")
	if rr.Code != http.StatusCreated {
		t.Fatalf("OIDC live POST: got %d want 201 body=%s", rr.Code, rr.Body.String())
	}
	mu.Lock()
	bodyText := lastPRBody
	mu.Unlock()
	if !strings.Contains(bodyText, "operator@kubeb.com") {
		t.Fatalf("expected OIDC actor email in PR body, got %q", bodyText)
	}
}
