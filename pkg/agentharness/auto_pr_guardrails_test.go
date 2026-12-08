package agentharness

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	"k8s.io/client-go/kubernetes/fake"
)

func TestMultiRepoRoutingBranchAndPathDeny(t *testing.T) {
	raw := `[
		{"key":"myk3s","url":"https://github.com/org/myk3s.git","base_branch":"main","branch_prefix":"sre-fix/","default":true},
		{"key":"quantvibe","url":"https://github.com/quant-vibe/quantvibe.git","base_branch":"main","match_namespaces":["quantvibe","quantvibe-*"],"match_images":["docker.io/quantvibe/*"]}
	]`
	repos, err := ParseGitRepoConfigs(raw)
	if err != nil {
		t.Fatalf("ParseGitRepoConfigs() error = %v", err)
	}
	if len(repos) != 2 {
		t.Fatalf("expected 2 repos, got %d", len(repos))
	}

	// Namespace match -> quantvibe
	r, ok := ResolveRepoForIssue(repos, "", &scanner.Issue{Namespace: "quantvibe-system-traders", Kind: "Pod", Name: "trader-0"})
	if !ok || r.Key != "quantvibe" {
		t.Fatalf("expected quantvibe repo by namespace, got %q (ok=%v)", r.Key, ok)
	}
	// Image match -> quantvibe
	r, ok = ResolveRepoForIssue(repos, "", &scanner.Issue{Namespace: "default", Details: "image docker.io/quantvibe/engine:v1.2 failed"})
	if !ok || r.Key != "quantvibe" {
		t.Fatalf("expected quantvibe repo by image, got %q", r.Key)
	}
	// Default fallback -> myk3s
	r, ok = ResolveRepoForIssue(repos, "", &scanner.Issue{Namespace: "monitoring", Kind: "Deployment", Name: "grafana"})
	if !ok || r.Key != "myk3s" {
		t.Fatalf("expected myk3s default repo, got %q", r.Key)
	}
	// Explicit target_repo overrides heuristics
	r, ok = ResolveRepoForIssue(repos, "myk3s", &scanner.Issue{Namespace: "quantvibe", Kind: "HelmRelease", Name: "qv"})
	if !ok || r.Key != "myk3s" {
		t.Fatalf("expected explicit myk3s repo, got %q", r.Key)
	}

	// Deterministic branch
	iss := &scanner.Issue{ID: "i1", Category: scanner.CategoryPDBDisruptionsBlocked, Namespace: "ohc", Kind: "PodDisruptionBudget", Name: "ohc-pg-primary"}
	b1 := DeterministicPRBranch("sre-fix/", iss)
	b2 := DeterministicPRBranch("sre-fix/", iss)
	if b1 != b2 || !strings.HasPrefix(b1, "sre-fix/") {
		t.Fatalf("branch not deterministic or invalid prefix: %q vs %q", b1, b2)
	}

	// Deny paths
	deniedCases := []string{
		"data/.vault/vault.yml",
		"data/.ssh/id_ed25519",
		"data/.kube/config",
		".github/workflows/ci.yaml",
		"certs/server.key",
		"apps/foo/tls.pem",
		"config/.env.production",
	}
	for _, p := range deniedCases {
		if _, denied := MatchDeniedPath(p, nil); !denied {
			t.Errorf("expected path %q to be denied", p)
		}
	}
	allowedCases := []string{
		"apps/sre/base/configmap.yaml",
		"apps/ohc/values.yaml",
		"apps/monitoring/templates/_alertmanager-config.tpl",
	}
	for _, p := range allowedCases {
		if pat, denied := MatchDeniedPath(p, nil); denied {
			t.Errorf("expected path %q to be allowed, matched %q", p, pat)
		}
	}

	// Secret scan (assemble test tokens dynamically so static repo secret scanners do not false-positive)
	fakePAT := "ghp" + "_" + strings.Repeat("a", 36)
	if kind, found := ScanPatchForSecrets("+token: " + fakePAT); !found || kind != "github_pat" {
		t.Fatalf("expected github_pat secret detection, got found=%v kind=%q", found, kind)
	}
	if _, found := ScanPatchForSecrets("-token: " + fakePAT + "\n+token: from-secret-ref"); found {
		t.Fatal("removed diff line should not trigger secret scan")
	}
}

func TestGitHubAppTokenProviderMintsAndCachesRS256Token(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})

	fakeInstallToken := "ghs" + "_ephemeral_install_token_123"
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/98765/access_tokens" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || strings.Count(auth, ".") != 2 {
			t.Errorf("expected RS256 JWT bearer token, got %q", auth)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      fakeInstallToken,
			"expires_at": time.Now().UTC().Add(45 * time.Minute),
		})
	}))
	defer srv.Close()

	provider, err := NewGitHubAppTokenProvider("12345", "98765", string(pemBytes), srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewGitHubAppTokenProvider() error = %v", err)
	}
	tok1, err := provider.Token(context.Background())
	if err != nil || tok1 != fakeInstallToken {
		t.Fatalf("first Token() = (%q, %v)", tok1, err)
	}
	tok2, err := provider.Token(context.Background())
	if err != nil || tok2 != tok1 {
		t.Fatalf("second Token() = (%q, %v)", tok2, err)
	}
	if calls != 1 {
		t.Fatalf("expected cached token reuse (calls=1), got %d", calls)
	}
}

func TestPhasePRGuardrailsAndObsProxy(t *testing.T) {
	// 1. PhasePR strictly blocks Kubernetes API mutations.
	if ok, _ := ValidateKubeRequest(PhasePR, http.MethodGet, "/api/v1/namespaces/default/pods", "", nil); !ok {
		t.Fatal("PhasePR should allow read-only GET on pods")
	}
	if ok, _ := ValidateKubeRequest(PhasePR, http.MethodDelete, "/api/v1/namespaces/default/pods/p1", "", nil); ok {
		t.Fatal("PhasePR MUST forbid Kubernetes DELETE mutations")
	}
	if ok, _ := ValidateKubeRequest(PhasePR, http.MethodPatch, "/apis/apps/v1/namespaces/default/deployments/d1", "", nil); ok {
		t.Fatal("PhasePR MUST forbid Kubernetes PATCH mutations")
	}

	// 2. BuildJobSpec for PhasePR keeps PlanServiceAccount (RO) and mounts multi-repo & obs proxy.
	client := fake.NewSimpleClientset()
	runner := NewK8sJobRunner(client, Config{
		Enabled:             true,
		ProxyEnabled:        true,
		PlanServiceAccount:  "sre-agent-solver-ro",
		ApplyServiceAccount: "sre-agent-solver-exec",
		GitOpsSecretName:    "sre-gitops-secrets",
		Repos: []GitRepoConfig{
			{Key: "myk3s", URL: "https://github.com/org/myk3s.git", Default: true},
			{Key: "quantvibe", URL: "https://github.com/quant-vibe/quantvibe.git"},
		},
		PrometheusURL:   "http://prometheus.monitoring.svc.cluster.local:9090",
		AlertmanagerURL: "http://alertmanager.monitoring.svc.cluster.local:9093",
	})
	job, err := runner.BuildJobSpecWithRuntime("sre-solver-pr-test", "prompt-cm", HarnessCodex, PhasePR, "gvisor", IsolationTierGVisor, nil)
	if err != nil {
		t.Fatalf("BuildJobSpecWithRuntime(PhasePR) error = %v", err)
	}
	if job.Spec.Template.Spec.ServiceAccountName != "sre-agent-solver-ro" {
		t.Fatalf("PhasePR SA = %q, MUST be read-only sre-agent-solver-ro", job.Spec.Template.Spec.ServiceAccountName)
	}
	agentContainer := job.Spec.Template.Spec.Containers[0]
	for _, env := range agentContainer.Env {
		if env.Name == "GITOPS_TOKEN" || env.Name == "GITHUB_APP_PRIVATE_KEY" {
			t.Fatalf("agent container must never receive %s", env.Name)
		}
	}
	hasObsPort := false
	for _, env := range agentContainer.Env {
		if env.Name == "SRE_EGRESS_ALLOW_LOCALHOST_PORTS" && strings.Contains(env.Value, "18083") {
			hasObsPort = true
		}
	}
	if !hasObsPort {
		t.Fatal("expected agent container SRE_EGRESS_ALLOW_LOCALHOST_PORTS to include 18083")
	}
	writableGitops := false
	hasReposMount := false
	for _, m := range agentContainer.VolumeMounts {
		if m.MountPath == "/workspace/gitops" && !m.ReadOnly {
			writableGitops = true
		}
		if m.MountPath == "/workspace/repos" && !m.ReadOnly {
			hasReposMount = true
		}
	}
	if !writableGitops || !hasReposMount {
		t.Fatalf("PhasePR expects writable /workspace/gitops (%v) and /workspace/repos (%v)", writableGitops, hasReposMount)
	}

	// 3. GuardrailProxy PhasePR Compare deny-path, closed-PR refusal, open-PR reuse, and max-open cap.
	const proxyToken = "proxy-secret-token"
	var compareFiles []map[string]string
	var branchPRs []map[string]any
	var openPRs []map[string]any
	var createdPRs, updatedPRs int

	mockGitHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/compare/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"files": compareFiles})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			if r.URL.Query().Get("state") == "all" {
				_ = json.NewEncoder(w).Encode(branchPRs)
			} else {
				_ = json.NewEncoder(w).Encode(openPRs)
			}
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/pulls/"):
			updatedPRs++
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			createdPRs++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"html_url": "https://github.com/quant-vibe/quantvibe/pull/77",
				"number":   77,
				"draft":    true,
			})
		case strings.HasSuffix(r.URL.Path, "/labels"):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `[]`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockGitHub.Close()

	mockProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"success","path":"`+r.URL.Path+`"}`)
	}))
	defer mockProm.Close()

	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePR,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: "https://127.0.0.1:6443",
		GitOpsAPIBaseURL: mockGitHub.URL,
		GitOpsToken:      "test-gitops-write-token",
		MaxOpenPRs:       2,
		Repos: []GitRepoConfig{
			{Key: "myk3s", URL: mockGitHub.URL + "/org/myk3s.git", BaseBranch: "main", BranchPrefix: "sre-fix/", Default: true},
			{Key: "quantvibe", URL: mockGitHub.URL + "/quant-vibe/quantvibe.git", BaseBranch: "main", BranchPrefix: "sre-fix/"},
		},
		PrometheusURL:   mockProm.URL,
		AlertmanagerURL: mockProm.URL,
	})
	if err != nil {
		t.Fatalf("NewGuardrailProxy() error = %v", err)
	}
	gitSrv := httptest.NewServer(proxy.GitOpsHandler())
	defer gitSrv.Close()
	obsSrv := httptest.NewServer(proxy.ObsHandler())
	defer obsSrv.Close()

	postPR := func(body map[string]any) (*http.Response, []byte) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, gitSrv.URL+"/gitops/pr", bytes.NewReader(raw))
		req.Header.Set("X-SRE-Proxy-Token", proxyToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// (a) Denied path in Compare API -> 403
	compareFiles = []map[string]string{{"filename": "data/.vault/vault.yml", "patch": "+foo: bar"}}
	resp, _ := postPR(map[string]any{"repo": "myk3s", "title": "bad", "head": "sre-fix/vault-edit", "base": "main"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for denied path data/.vault/vault.yml, got %d", resp.StatusCode)
	}

	// (b) Secret leak in Compare patch -> 403
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	compareFiles = []map[string]string{{"filename": "apps/sre/config.yaml", "patch": "+key: " + fakeAWSKey}}
	resp, _ = postPR(map[string]any{"repo": "myk3s", "title": "leak", "head": "sre-fix/leak", "base": "main"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for AWS key in diff, got %d", resp.StatusCode)
	}

	// (c) Closed-without-merge PR -> 409 skipped_closed
	compareFiles = []map[string]string{{"filename": "apps/sre/config.yaml", "patch": "+replicas: 2"}}
	branchPRs = []map[string]any{{"number": 12, "state": "closed", "html_url": "https://github.com/org/myk3s/pull/12", "merged_at": nil}}
	resp, body := postPR(map[string]any{"repo": "myk3s", "title": "retry", "head": "sre-fix/closed-1", "base": "main"})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), `"skipped_closed":true`) {
		t.Fatalf("expected 409 skipped_closed, got %d body=%s", resp.StatusCode, string(body))
	}

	// (d) Open PR reuse -> 200 reused:true + PATCH
	branchPRs = []map[string]any{{"number": 15, "state": "open", "html_url": "https://github.com/org/myk3s/pull/15", "draft": true}}
	resp, body = postPR(map[string]any{"repo": "myk3s", "title": "updated", "head": "sre-fix/open-1", "base": "main"})
	if resp.StatusCode != http.StatusOK || updatedPRs != 1 || !strings.Contains(string(body), `"reused":true`) {
		t.Fatalf("expected 200 reused PR, got %d updated=%d body=%s", resp.StatusCode, updatedPRs, string(body))
	}

	// (e) MaxOpenPRs cap reached -> 429
	branchPRs = nil
	openPRs = []map[string]any{
		{"number": 1, "state": "open", "head": map[string]string{"ref": "sre-fix/a"}},
		{"number": 2, "state": "open", "head": map[string]string{"ref": "sre-fix/b"}},
	}
	resp, _ = postPR(map[string]any{"repo": "quantvibe", "title": "cap", "head": "sre-fix/c", "base": "main"})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when max_open_prs reached, got %d", resp.StatusCode)
	}

	// (f) Clean new Draft PR on secondary repo quantvibe -> 201
	openPRs = nil
	resp, body = postPR(map[string]any{"repo": "quantvibe", "title": "fix trader cpu", "head": "sre-fix/cpu", "base": "main", "draft": true})
	if resp.StatusCode != http.StatusCreated || createdPRs != 1 || !strings.Contains(string(body), `"repo_key":"quantvibe"`) {
		t.Fatalf("expected 201 on quantvibe repo, got %d created=%d body=%s", resp.StatusCode, createdPRs, string(body))
	}

	// (g) ObsHandler allows GET Prometheus/Alertmanager allowlisted endpoints, blocks POST and admin paths
	req, _ := http.NewRequest(http.MethodGet, obsSrv.URL+"/prometheus/api/v1/query?query=up", nil)
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for GET prom query, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	req, _ = http.NewRequest(http.MethodPost, obsSrv.URL+"/prometheus/api/v1/query", nil)
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for POST to obs proxy, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, obsSrv.URL+"/prometheus/api/v1/admin/tsdb/delete_series", nil)
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for admin prometheus path, got %d", resp.StatusCode)
	}
}

func TestDeterministicPRBranchControllerStableAndLegacyStemDedup(t *testing.T) {
	dsPodA := &scanner.Issue{
		ID:        "log-falco-a",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-4q2fp",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Category:  scanner.CategoryPodLogError,
		Summary:   "Transient error snippet A",
		Details:   "line 1: timeout connecting to endpoint 10.42.1.5",
	}
	dsPodB := &scanner.Issue{
		ID:        "log-falco-b",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-9x2ab",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Category:  scanner.CategoryPodLogError,
		Summary:   "Different log snippet B",
		Details:   "line 2: connection reset by peer 10.42.6.9",
	}

	bA := DeterministicPRBranch("sre-fix/", dsPodA)
	bB := DeterministicPRBranch("sre-fix/", dsPodB)
	if bA != bB {
		t.Fatalf("DaemonSet sibling pods must share exact deterministic branch: %q vs %q", bA, bB)
	}
	stemA := DeterministicPRBranchStem("sre-fix/", dsPodA)
	if stemA != "sre-fix/podlogerror-falco-falco-" {
		t.Fatalf("unexpected DaemonSet stem: %q", stemA)
	}
	if !strings.HasPrefix("sre-fix/podlogerror-falco-falco-4q2fp-7875135f", stemA) {
		t.Fatalf("stem %q must match legacy pod-hash branch", stemA)
	}

	// Deployment pods without OwnerKind populated still strip pod hash suffixes.
	depPodA := &scanner.Issue{
		ID:        "dep-a",
		Namespace: "apps",
		Kind:      "Pod",
		Name:      "payments-api-7c9d8b6f5-abc12",
		Category:  scanner.CategoryCrashLoop,
	}
	depPodB := &scanner.Issue{
		ID:        "dep-b",
		Namespace: "apps",
		Kind:      "Pod",
		Name:      "payments-api-5f4e3d2c1-xyz99",
		Category:  scanner.CategoryCrashLoop,
	}
	if gotA, gotB := DeterministicPRBranch("sre-fix/", depPodA), DeterministicPRBranch("sre-fix/", depPodB); gotA != gotB {
		t.Fatalf("Deployment pods after rollout must share branch: %q vs %q", gotA, gotB)
	}

	// StatefulSet pod stem matches legacy pod-ordinal branch.
	stsPod := &scanner.Issue{
		Namespace: "monitoring",
		Kind:      "Pod",
		Name:      "fleet-malware-scanner-0",
		Parent:    &scanner.ResourceRef{Namespace: "monitoring", Kind: "StatefulSet", Name: "fleet-malware-scanner"},
		Category:  scanner.CategoryPodLogError,
	}
	stsStem := DeterministicPRBranchStem("sre-fix/", stsPod)
	if !strings.HasPrefix("sre-fix/podlogerror-monitoring-fleet-malware-scanner-0-bc8914dc", stsStem) {
		t.Fatalf("StatefulSet stem %q must match legacy ordinal branch", stsStem)
	}
}

func TestLookupGitHubBranchPRAndGuardrailStemReuse(t *testing.T) {
	var allPRs []map[string]any
	var openPRs []map[string]any
	var createdPRs, updatedPRs int

	mockGitHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/compare/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]string{{"filename": "apps/falco/values.yaml", "patch": "+enabled: true"}},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			if r.URL.Query().Get("state") == "all" {
				_ = json.NewEncoder(w).Encode(allPRs)
			} else {
				_ = json.NewEncoder(w).Encode(openPRs)
			}
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/pulls/"):
			updatedPRs++
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			createdPRs++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"html_url": "https://github.com/org/myk3s/pull/99",
				"number":   99,
				"draft":    true,
			})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockGitHub.Close()

	repoURL := mockGitHub.URL + "/org/myk3s.git"
	tok := "test-lookup-token"

	// 1. Exact open branch match.
	allPRs = []map[string]any{{
		"number":   10,
		"state":    "open",
		"html_url": "https://github.com/org/myk3s/pull/10",
		"draft":    true,
		"head":     map[string]string{"ref": "sre-fix/podlogerror-falco-falco-a1b2c3d4"},
	}}
	res, err := LookupGitHubBranchPR(context.Background(), mockGitHub.Client(), mockGitHub.URL, repoURL, tok, "sre-fix/podlogerror-falco-falco-a1b2c3d4", "sre-fix/podlogerror-falco-falco-")
	if err != nil || !res.Found || res.State != "open" || res.PRNumber != 10 {
		t.Fatalf("expected exact open PR #10, got res=%+v err=%v", res, err)
	}

	// 2. Closed without merge -> Found=true, State="closed", Merged=false.
	allPRs = []map[string]any{{
		"number":    11,
		"state":     "closed",
		"merged_at": nil,
		"html_url":  "https://github.com/org/myk3s/pull/11",
		"head":      map[string]string{"ref": "sre-fix/podlogerror-falco-falco-a1b2c3d4"},
	}}
	res, err = LookupGitHubBranchPR(context.Background(), mockGitHub.Client(), mockGitHub.URL, repoURL, tok, "sre-fix/podlogerror-falco-falco-a1b2c3d4", "sre-fix/podlogerror-falco-falco-")
	if err != nil || !res.Found || res.State != "closed" || res.Merged || res.PRNumber != 11 {
		t.Fatalf("expected closed-unmerged PR #11, got res=%+v err=%v", res, err)
	}

	// 3. Stem fallback matches legacy pod-hash open PR even when exact head differs.
	allPRs = nil
	openPRs = []map[string]any{{
		"number":   1,
		"state":    "open",
		"html_url": "https://github.com/org/myk3s/pull/1",
		"draft":    true,
		"head":     map[string]string{"ref": "sre-fix/podlogerror-falco-falco-4q2fp-7875135f"},
	}}
	res, err = LookupGitHubBranchPR(context.Background(), mockGitHub.Client(), mockGitHub.URL, repoURL, tok, "sre-fix/podlogerror-falco-falco-a1b2c3d4", "sre-fix/podlogerror-falco-falco-")
	if err != nil || !res.Found || res.State != "open" || res.PRNumber != 1 {
		t.Fatalf("expected stem fallback open PR #1, got res=%+v err=%v", res, err)
	}

	// 4. Guardrail proxy stem-level dedup reuses legacy open PR even at MaxOpenPRs cap.
	const proxyToken = "stem-dedup-proxy-token"
	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:            PhasePR,
		ProxyToken:       proxyToken,
		KubeAPIServerURL: "https://127.0.0.1:6443",
		GitOpsAPIBaseURL: mockGitHub.URL,
		GitOpsToken:      tok,
		MaxOpenPRs:       1, // already at cap with PR #1
		Repos: []GitRepoConfig{
			{Key: "myk3s", URL: repoURL, BaseBranch: "main", BranchPrefix: "sre-fix/", Default: true},
		},
	})
	if err != nil {
		t.Fatalf("NewGuardrailProxy() error = %v", err)
	}
	gitSrv := httptest.NewServer(proxy.GitOpsHandler())
	defer gitSrv.Close()

	raw, _ := json.Marshal(map[string]any{
		"repo":  "myk3s",
		"title": "fix(falco): update",
		"head":  "sre-fix/podlogerror-falco-falco-a1b2c3d4",
		"base":  "main",
		"draft": true,
	})
	req, _ := http.NewRequest(http.MethodPost, gitSrv.URL+"/gitops/pr", bytes.NewReader(raw))
	req.Header.Set("X-SRE-Proxy-Token", proxyToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /gitops/pr error = %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"reused":true`) || !strings.Contains(string(body), `"pr_number":1`) {
		t.Fatalf("expected 200 reused PR #1 via stem dedup, got status=%d body=%s", resp.StatusCode, string(body))
	}
	if createdPRs != 0 || updatedPRs != 1 {
		t.Fatalf("expected createdPRs=0 updatedPRs=1, got created=%d updated=%d", createdPRs, updatedPRs)
	}
}

func TestParsePRResultOutputForRepoRejectsCrossRepoURLs(t *testing.T) {
	if _, err := ParsePRResultOutputForRepo("   ", "https://github.com/org/myk3s.git"); err == nil {
		t.Fatal("expected error for empty output")
	}

	crossRepoMarked := "===SRE_PR_RESULT_BEGIN===\n" +
		`{"pr_url":"https://github.com/grafana/grafana/pull/120283","pr_number":120283}` +
		"\n===SRE_PR_RESULT_END===\n"
	if _, err := ParsePRResultOutputForRepo(crossRepoMarked, "https://github.com/org/myk3s.git"); err == nil {
		t.Fatal("expected ParsePRResultOutputForRepo to reject cross-repo marked PR URL")
	}

	crossRepoJSONLine := `{"html_url":"https://github.com/grafana/grafana/pull/120283","number":120283}` + "\n"
	if _, err := ParsePRResultOutputForRepo(crossRepoJSONLine, "https://github.com/org/myk3s.git"); err == nil {
		t.Fatal("expected ParsePRResultOutputForRepo to reject cross-repo JSON line PR URL")
	}

	nonGitHubJSONLine := `{"pr_url":"https://gitlab.example.com/org/myk3s/-/merge_requests/5","pr_number":5}` + "\n"
	if _, err := ParsePRResultOutputForRepo(nonGitHubJSONLine, "https://github.com/org/myk3s.git"); err == nil {
		t.Fatal("expected ParsePRResultOutputForRepo to reject non-GitHub URL when scoped to GitHub owner/repo")
	}

	mixedPlaintext := "Investigated upstream issue https://github.com/grafana/grafana/pull/120283\n" +
		"Opened GitOps PR https://github.com/ORG/MyK3s/pull/42\n" +
		"Reference again: https://github.com/kubernetes/kubernetes/pull/999\n"
	got, err := ParsePRResultOutputForRepo(mixedPlaintext, "git@github.com:org/myk3s.git")
	if err != nil {
		t.Fatalf("ParsePRResultOutputForRepo(ssh repo URL) error = %v", err)
	}
	if got.PRURL != "https://github.com/ORG/MyK3s/pull/42" || got.PRNumber != 42 {
		t.Fatalf("unexpected PRResult: %+v", got)
	}

	// Skipped-closed without URL or with matching repo URL succeeds; cross-repo skipped_closed is ignored.
	skippedNoURL := "===SRE_PR_RESULT_BEGIN===\n" + `{"skipped_closed":true,"repo_key":"myk3s"}` + "\n===SRE_PR_RESULT_END===\n"
	resSkipped, err := ParsePRResultOutputForRepo(skippedNoURL, "org/myk3s")
	if err != nil || !resSkipped.SkippedClosed {
		t.Fatalf("ParsePRResultOutputForRepo(skipped_closed) = (%+v, %v), want SkippedClosed=true", resSkipped, err)
	}
	skippedCrossRepo := `{"skipped_closed":true,"pr_url":"https://github.com/grafana/grafana/pull/9"}`
	if _, err := ParsePRResultOutputForRepo(skippedCrossRepo, "org/myk3s"); err == nil {
		t.Fatal("expected ParsePRResultOutputForRepo to reject cross-repo skipped_closed payload")
	}

	// Empty expectedRepoURL retains legacy permissive behavior.
	unscoped, err := ParsePRResultOutput("Opened https://github.com/grafana/grafana/pull/120283")
	if err != nil || unscoped.PRNumber != 120283 {
		t.Fatalf("ParsePRResultOutput() unscoped = (%+v, %v), want PR #120283", unscoped, err)
	}

	// Valid marked block and JSON line matching target repo succeed directly.
	validMarked := "===SRE_PR_RESULT_BEGIN===\n" +
		`{"pr_url":"https://github.com/org/myk3s/pull/51","pr_number":51}` +
		"\n===SRE_PR_RESULT_END===\n"
	gotMarked, err := ParsePRResultOutputForRepo(validMarked, "https://github.com/org/myk3s.git")
	if err != nil || gotMarked.PRNumber != 51 {
		t.Fatalf("ParsePRResultOutputForRepo(validMarked) = (%+v, %v), want PR #51", gotMarked, err)
	}
	validJSONLine := `{"html_url":"https://github.com/org/myk3s/pull/52","number":52}` + "\n"
	gotJSONLine, err := ParsePRResultOutputForRepo(validJSONLine, "https://github.com/org/myk3s.git")
	if err != nil || gotJSONLine.PRNumber != 52 {
		t.Fatalf("ParsePRResultOutputForRepo(validJSONLine) = (%+v, %v), want PR #52", gotJSONLine, err)
	}
	// Malformed expectedRepoURL (no owner/repo) degrades safely to unscoped matching; nil result never matches.
	if owner, repo := expectedPRRepoOwnerName("not-a-repo"); owner != "" || repo != "" {
		t.Fatalf("expectedPRRepoOwnerName(\"not-a-repo\") = (%q, %q), want empty", owner, repo)
	}
	if prResultMatchesExpectedRepo(nil, "org", "myk3s") {
		t.Fatal("prResultMatchesExpectedRepo(nil) = true, want false")
	}
}
