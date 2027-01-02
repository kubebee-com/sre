package legacyserver

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/maintenance"
	maintkube "github.com/kubebee-com/sre/pkg/maintenance/kube"
	"github.com/kubebee-com/sre/pkg/webhttp"
)

func TestLegacyDashboardAutoMaintenanceUIContracts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for Auto-Maintenance UI contract tests")
	}
	output, err := exec.Command(node, "static/testdata/maintenance-ui.js").CombinedOutput()
	if err != nil {
		t.Fatalf("legacyserver auto-maintenance UI contract: %v\n%s", err, output)
	}
}

func TestLegacyDashboardUniFiAndAutoMaintenanceStaticContracts(t *testing.T) {
	indexBytes, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	bootstrapBytes, err := staticFS.ReadFile("static/bootstrap.html")
	if err != nil {
		t.Fatalf("read embedded bootstrap.html: %v", err)
	}
	appBytes, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}

	indexText := string(indexBytes)
	bootstrapText := string(bootstrapBytes)
	appText := string(appBytes)

	// Zero external font CDNs & strict clean-room markup checks
	for _, forbidden := range []struct {
		name, haystack, needle string
	}{
		{"google fonts CDN in index.html", indexText, "fonts.googleapis.com"},
		{"gstatic CDN in index.html", indexText, "fonts.gstatic.com"},
		{"google fonts CDN in bootstrap.html", bootstrapText, "fonts.googleapis.com"},
		{"gstatic CDN in bootstrap.html", bootstrapText, "fonts.gstatic.com"},
		{"duplicate switch label wrapper", indexText, `<label class="switch">`},
		{"unconditional section-anomalies display block overriding .hidden", indexText, `#section-anomalies { display: block; }`},
		{"low-contrast dark skip-link background", indexText, `.skip-link:focus-visible { position: fixed; left: 12px; top: 12px; width: auto; height: auto; overflow: visible; padding: 8px 14px; border-radius: 8px; background: var(--blue);`},
		{"raw unauthenticated maintenance fetch", appText, "fetch('/api/v1/maintenance"},
		{"raw template maintenance fetch", appText, "fetch(`/api/v1/maintenance"},
	} {
		if strings.Contains(forbidden.haystack, forbidden.needle) {
			t.Errorf("forbidden pattern %s (%q) detected", forbidden.name, forbidden.needle)
		}
	}

	inlineEventRe := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	if inlineEventRe.MatchString(indexText) {
		t.Errorf("index.html contains inline event handler violating strict CSP")
	}
	if inlineEventRe.MatchString(bootstrapText) {
		t.Errorf("bootstrap.html contains inline event handler violating strict CSP")
	}

	// Required UniFi styling & Auto-Maintenance UI structural markers in index.html
	for _, marker := range []string{
		`#006fff`,
		`#0066eb`,
		`#3b8eff`,
		`#0c0f14`,
		`#141922`,
		`#section-anomalies:not(.hidden) { display: block; }`,
		`background: var(--blue-btn); color: #fff;`,
		`#section-maintenance select, #section-maintenance input[type="time"] { font-size: 16px; min-block-size: 44px; }`,
		`id="section-maintenance" role="tabpanel"`,
		`[hidden] { display: none !important; }`,
		`.status-strip`,
		`.settings-card`,
		`.switch-track`,
		`.day-pill`,
		`.segmented`,
		`.save-bar`,
		`.rail-dot`,
		`id="nav-maintenance"`,
		`id="nav-dot-maintenance"`,
		`id="tab-maintenance"`,
		`id="section-maintenance"`,
		`id="maint-status-strip"`,
		`id="maint-readiness-pill"`,
		`id="maint-gate-badges"`,
		`id="maint-next-window"`,
		`id="maint-reboot-count"`,
		`id="maint-k3s-versions"`,
		`id="maint-os-auto-install"`,
		`id="maint-os-auto-reboot"`,
		`id="maint-os-days"`,
		`id="maint-os-start"`,
		`id="maint-os-end"`,
		`id="maint-os-tz"`,
		`id="maint-os-cooldown"`,
		`id="maint-k3s-enabled"`,
		`id="maint-k3s-channel"`,
		`id="maint-k3s-days"`,
		`id="maint-k3s-concurrency"`,
		`1 node at a time`,
		`id="maint-k3s-approval"`,
		`VaultNotReady`,
		`LonghornInstanceManagerNotReady`,
		`CNPGInstanceNotReady`,
		`KubeNodeNotReady`,
		`id="maint-gate-vault"`,
		`id="maint-gate-longhorn"`,
		`id="maint-gate-cnpg"`,
		`id="maint-gate-nodes"`,
		`id="maint-gate-critical"`,
		`role="switch"`,
		`id="maint-save-bar"`,
		`id="maint-discard"`,
		`id="maint-preview"`,
		`id="maint-apply"`,
		`id="maint-open-pr-banner"`,
		`id="maint-result-panel"`,
		`data-value="pr"`,
		`data-day="su"`,
	} {
		if !strings.Contains(indexText, marker) {
			t.Errorf("legacyserver index.html missing UniFi / Auto-Maintenance marker %q", marker)
		}
	}

	// Required Track 3 API contract markers in app.js
	for _, marker := range []string{
		`/api/v1/maintenance/status`,
		`/api/v1/maintenance/settings`,
		`dry_run=true`,
		`unattended_upgrades_enabled`,
		`auto_reboot_enabled`,
		`reboot_days`,
		`lock_release_delay`,
		`approval_mode`,
		`validation_errors`,
		`resetMaintenanceState`,
		`loadMaintenance`,
	} {
		if !strings.Contains(appText, marker) {
			t.Errorf("legacyserver app.js missing Auto-Maintenance API marker %q", marker)
		}
	}

	// Verify strict SHA-256 CSP on authenticated /static/index.html as well
	s := NewServer(0, nil, nil, nil, nil, ServerOptions{APIToken: testAPIToken})
	h := testHandler(t, s)
	req := httptest.NewRequest(http.MethodGet, "/static/index.html", nil)
	req.RemoteAddr = "192.0.2.15:4321"
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /static/index.html status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `id="section-maintenance"`) {
		t.Errorf("served /static/index.html missing section-maintenance")
	}
	csp := rr.Header().Get("Content-Security-Policy")
	for _, hash := range webhttp.InlineScriptSHA256Sources([][]byte{bootstrapBytes, indexBytes}, appBytes) {
		if !strings.Contains(csp, hash) {
			t.Errorf("CSP on /static/index.html missing expected SHA-256 script hash %s", hash)
		}
	}
}

func TestLegacyDashboardAutoMaintenanceLiveServerEndToEnd(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for live-server Auto-Maintenance UI E2E test")
	}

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
		prNumber     = 0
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
			prNumber = 12
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   12,
				"state":    "open",
				"html_url": "https://github.com/acme/myk3s/pull/12",
			})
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

	releaseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"id": "v1.35", "latest": "v1.35.7+k3s1"},
			},
		})
	}))
	defer releaseServer.Close()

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
		K3sReleaseURL:   releaseServer.URL,
	}, collector, ghServer.Client())
	if err != nil {
		t.Fatalf("NewServiceFromConfig() error = %v", err)
	}
	maintSvc.Now = func() time.Time { return fixedNow }

	s := NewServer(0, nil, nil, nil, nil, ServerOptions{
		APIToken:    testAPIToken,
		Maintenance: maintSvc,
	})
	liveServer := httptest.NewServer(testHandler(t, s))
	defer liveServer.Close()

	cmd := exec.Command(node, "static/testdata/maintenance-ui.js")
	cmd.Env = append(os.Environ(),
		"MAINT_LIVE_BASE_URL="+liveServer.URL,
		"MAINT_LIVE_TOKEN="+testAPIToken,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("live-server auto-maintenance UI E2E failed: %v\n%s", err, output)
	}
	if nonReadMethods() != 0 {
		t.Fatalf("collector issued %d non-GET requests to Kubernetes", nonReadMethods())
	}
	mu.Lock()
	defer mu.Unlock()
	if prNumber != 12 {
		t.Fatalf("expected live UI E2E to open PR #12, got %d", prNumber)
	}
	if !strings.Contains(filesByRef["sre-fix/auto-maintenance-settings"], `lock_release_delay: "45m"`) {
		t.Fatalf("expected committed cluster.yml to contain lock_release_delay: \"45m\", got:\n%s", filesByRef["sre-fix/auto-maintenance-settings"])
	}
}
