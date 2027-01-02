package orchestrator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/authorization"
	"github.com/kubebee-com/sre/pkg/identity"
	"github.com/kubebee-com/sre/pkg/maintenance"
	"github.com/kubebee-com/sre/pkg/storage/postgres"
)

func TestMaintenanceEndpointsAuthRBACDryRunAndGitOpsPR(t *testing.T) {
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
			writeCount++
			var body struct {
				Content string `json:"content"`
				Branch  string `json:"branch"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := base64.StdEncoding.DecodeString(body.Content)
			filesByRef[body.Branch] = string(raw)
			shaByRef[body.Branch] = "sha-branch-2"
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]string{"sha": "commit-abc"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/pulls":
			if prNumber == 0 {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"number":   prNumber,
				"state":    "open",
				"html_url": "https://github.com/acme/myk3s/pull/7",
				"head":     map[string]string{"ref": "sre-fix/auto-maintenance-settings"},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/pulls":
			writeCount++
			prNumber = 7
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   7,
				"state":    "open",
				"html_url": "https://github.com/acme/myk3s/pull/7",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/myk3s/pulls/7":
			writeCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "state": "open"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghServer.Close()

	clusterServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(maintenance.ClusterSnapshot{
			CollectedAt: time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC),
			Nodes:       []maintenance.NodeStatus{{Name: "sjc-1-1", Ready: true, K3sVersion: "v1.35.6+k3s1"}},
			Kured:       maintenance.KuredStatus{DaemonSetPresent: true, DesiredNumberScheduled: 1, NumberReady: 1},
			Vault:       &maintenance.WorkloadHealth{PodsTotal: 1, PodsReady: 1},
			Longhorn:    &maintenance.WorkloadHealth{PodsTotal: 3, PodsReady: 3},
			CNPG:        &maintenance.CNPGHealth{ClustersTotal: 1, ClustersHealthy: 1, PodsTotal: 2, PodsReady: 2},
		})
	}))
	defer clusterServer.Close()

	alertServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer alertServer.Close()

	maintSvc, err := maintenance.NewServiceFromConfig(maintenance.Config{
		RepoURL:          "https://github.com/acme/myk3s",
		APIBaseURL:       ghServer.URL,
		BaseBranch:       "main",
		BranchPrefix:     "sre-fix/",
		ConfigPath:       "data/configs/cluster.yml",
		Token:            "test-gitops-token",
		ClusterStatusURL: clusterServer.URL,
		AlertmanagerURL:  alertServer.URL,
	}, nil, ghServer.Client())
	if err != nil {
		t.Fatalf("NewServiceFromConfig() error = %v", err)
	}

	scope := identity.Scope{OrganizationID: "org1", ClusterID: "prod", ApplicationID: "platform"}
	policy, err := authorization.NewPolicy([]authorization.Binding{
		{Scope: scope, Group: "viewers", Role: authorization.Viewer},
		{Scope: scope, Group: "investigators", Role: authorization.Investigator},
		{Scope: scope, Group: "owners", Role: authorization.Owner},
		{Scope: scope, Group: "admins", Role: authorization.Administrator},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	principals := map[string]identity.Principal{
		"viewer-token": {ID: "viewer-user", Issuer: "https://idp.example", Groups: []string{"viewers"}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		"inv-token":    {ID: "inv-user", Issuer: "https://idp.example", Groups: []string{"investigators"}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		"owner-token":  {ID: "owner-user", Issuer: "https://idp.example", Groups: []string{"owners"}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		"admin-token":  {ID: "admin-user", Issuer: "https://idp.example", Groups: []string{"admins"}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		"nobody-token": {ID: "nobody-user", Issuer: "https://idp.example", Groups: []string{"unassigned"}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
	}

	srv, err := New(Config{
		DB:          &postgres.Store{},
		Policy:      policy,
		Maintenance: maintSvc,
		PublicURL:   "https://sre.example",
		Verifier: verifierFunc(func(_ context.Context, token string) (identity.Principal, error) {
			p, ok := principals[token]
			if !ok {
				return identity.Principal{}, identity.ErrUnauthenticated
			}
			return p, nil
		}),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	// Use in-memory browser session store for CSRF cookie test.
	srv.config.AuthStore = memoryAuthStore{server: srv}
	srv.sessions["owner-sess"] = browserSession{
		principal: principals["owner-token"],
		csrf:      "csrf-secret-123",
	}

	scopeQ := "?organization_id=org1&cluster_id=prod&application_id=platform"

	// 1. Unauthenticated requests rejected with 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/maintenance/status"},
		{http.MethodGet, "/api/v1/maintenance/settings"},
		{http.MethodPost, "/api/v1/maintenance/settings"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauthenticated: got %d want 401", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Asserted identity header rejected with 400; cross-origin rejected with 403.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/maintenance/status", nil)
	req.Header.Set("Authorization", "Bearer owner-token")
	req.Header.Set("X-User-Email", "spoof@example.com")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("spoofed X-User-Email: got %d want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/maintenance/status", nil)
	req.Header.Set("Authorization", "Bearer owner-token")
	req.Header.Set("Origin", "https://attacker.example")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin request: got %d want 403", rec.Code)
	}

	// 3. RBAC: nobody -> 403; cross-scope & partial scope -> 403; Viewer/Investigator GET=200, POST=403.
	for _, tc := range []struct {
		method, path, token string
		want                int
	}{
		{http.MethodGet, "/api/v1/maintenance/status", "nobody-token", http.StatusForbidden},
		{http.MethodGet, "/api/v1/maintenance/status?organization_id=org1&cluster_id=other&application_id=platform", "owner-token", http.StatusForbidden},
		{http.MethodGet, "/api/v1/maintenance/status?cluster_id=prod", "owner-token", http.StatusForbidden},
		{http.MethodGet, "/api/v1/maintenance/status", "viewer-token", http.StatusOK},
		{http.MethodGet, "/api/v1/maintenance/settings" + scopeQ, "viewer-token", http.StatusOK},
		{http.MethodGet, "/api/v1/maintenance/settings", "admin-token", http.StatusOK},
		{http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", "viewer-token", http.StatusForbidden},
		{http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", "inv-token", http.StatusForbidden},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s (%s): got %d want %d body=%s", tc.method, tc.path, tc.token, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 4. GET /api/v1/maintenance/status returns full readiness + safety_gates + next_window.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/maintenance/status", nil)
	req.Header.Set("Authorization", "Bearer owner-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status failed: %d %s", rec.Code, rec.Body.String())
	}
	var statusResp maintenance.StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if !statusResp.Readiness.ReadyForMaintenance || statusResp.Readiness.Status != maintenance.ReadinessReady {
		t.Fatalf("expected Ready status, got %+v", statusResp.Readiness)
	}
	if len(statusResp.SafetyGates) != 5 {
		t.Fatalf("expected 5 safety gates, got %d", len(statusResp.SafetyGates))
	}

	// 5. GET /api/v1/maintenance/settings returns settings + defaults + schema + source.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/maintenance/settings", nil)
	req.Header.Set("Authorization", "Bearer owner-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings failed: %d %s", rec.Code, rec.Body.String())
	}
	var settingsResp maintenance.SettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &settingsResp); err != nil {
		t.Fatalf("decode settings response: %v", err)
	}
	if settingsResp.Schema.ConfigPath != "data/configs/cluster.yml" || settingsResp.Source.ConfiguredK3sVersion != "v1.35.6+k3s1" {
		t.Fatalf("unexpected settings response: %+v", settingsResp)
	}

	// 6. Browser cookie POST without CSRF is rejected (401); with Origin + CSRF succeeds for dry-run (200).
	desired := maintenance.DefaultSettings()
	desired.OSUpdates.RebootDays = []string{"su", "we"}
	desired.K3sUpgrade.Channel = maintenance.ChannelPatch
	desired.K3sUpgrade.ApprovalMode = maintenance.ApprovalModePatchCVE
	directPayload, _ := json.Marshal(desired)

	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", bytes.NewReader(directPayload))
	req.AddCookie(&http.Cookie{Name: "__Host-sre-session", Value: "owner-sess"})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie POST without CSRF: got %d want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings?dry_run=true", bytes.NewReader(directPayload))
	req.AddCookie(&http.Cookie{Name: "__Host-sre-session", Value: "owner-sess"})
	req.Header.Set("Origin", "https://sre.example")
	req.Header.Set("X-SRE-CSRF", "csrf-secret-123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie POST dry-run with CSRF: got %d want 200: %s", rec.Code, rec.Body.String())
	}
	var dryResp maintenance.UpdateSettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &dryResp); err != nil {
		t.Fatalf("decode dry-run response: %v", err)
	}
	if !dryResp.DryRun || !dryResp.Changed || dryResp.PR != nil || !strings.Contains(dryResp.Diff, "+  auto_maintenance:") {
		t.Fatalf("unexpected dry-run response: %+v", dryResp)
	}
	mu.Lock()
	wc := writeCount
	mu.Unlock()
	if wc != 0 {
		t.Fatalf("dry-run triggered %d GitHub writes; want 0", wc)
	}

	// 7. Invalid settings return 400 with structured validation_errors; unknown JSON fields & invalid dry_run return 400.
	invalid := desired
	invalid.K3sUpgrade.Concurrency = 99
	invalid.OSUpdates.TimeZone = "Invalid/Zone"
	invalidBytes, _ := json.Marshal(map[string]any{"settings": invalid})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings", bytes.NewReader(invalidBytes))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings: got %d want 400", rec.Code)
	}
	var valResp struct {
		Error            string                   `json:"error"`
		ValidationErrors []maintenance.FieldError `json:"validation_errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &valResp); err != nil || len(valResp.ValidationErrors) < 2 {
		t.Fatalf("expected >=2 structured validation_errors, got %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings", strings.NewReader(`{"unknown_field":true}`))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown JSON field: got %d want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings?dry_run=notabool", bytes.NewReader(directPayload))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid dry_run bool: got %d want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings?dry_run=true&dry_run=false", bytes.NewReader(directPayload))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("repeated dry_run param: got %d want 400", rec.Code)
	}

	oversized := `{"commit_message":"` + strings.Repeat("x", 70000) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings", strings.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized settings body: got %d want 413", rec.Code)
	}

	// 8. Live POST with wrapped envelope opens PR #7 and returns 201 Created.
	wrappedPayload, _ := json.Marshal(maintenance.UpdateSettingsRequest{
		Settings:      desired,
		CommitMessage: "chore(maintenance): enable weekly patch auto-merge",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance/settings"+scopeQ, bytes.NewReader(wrappedPayload))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("live PR POST: got %d want 201: %s", rec.Code, rec.Body.String())
	}
	var liveResp maintenance.UpdateSettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &liveResp); err != nil {
		t.Fatalf("decode live response: %v", err)
	}
	if liveResp.DryRun || !liveResp.Changed || liveResp.PR == nil || liveResp.PR.Number != 7 || liveResp.PR.URL == "" {
		t.Fatalf("unexpected live PR response: %+v", liveResp)
	}
}

func TestDeploymentConfigValidatesMaintenanceSection(t *testing.T) {
	valid := `{"applications":[{"scope":{"organization_id":"o","cluster_id":"c","application_id":"a"},"owner_group":"team"}],"bindings":[],"providers":[{"id":"safe","provider":"rule","scopes":[{"organization_id":"o","cluster_id":"c","application_id":"a"}]}],"maintenance":{"repo_url":"https://github.com/acme/myk3s","base_branch":"main","config_path":"data/configs/cluster.yml","token_env":"SRE_GITOPS_TOKEN"}}`
	cfg, err := ReadDeploymentConfig(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("ReadDeploymentConfig(valid maintenance) error = %v", err)
	}
	if cfg.Maintenance == nil || cfg.Maintenance.RepoURL != "https://github.com/acme/myk3s" {
		t.Fatalf("unexpected parsed maintenance config: %+v", cfg.Maintenance)
	}

	badPath := strings.Replace(valid, "data/configs/cluster.yml", "data/.vault/cluster.yml", 1)
	if _, err := ReadDeploymentConfig(strings.NewReader(badPath)); err == nil {
		t.Fatal("denied maintenance config_path was accepted")
	}

	badInlineSecret := strings.Replace(valid, `"token_env":"SRE_GITOPS_TOKEN"`, `"token":"ghp_inline_secret"`, 1)
	if _, err := ReadDeploymentConfig(strings.NewReader(badInlineSecret)); err == nil {
		t.Fatal("inline maintenance token in deployment config was accepted")
	}
}
