package maintenance

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAlertmanagerAndK3sReleaseClientsOverRealHTTP(t *testing.T) {
	now := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)

	amServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v2/alerts" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"labels":       map[string]string{"alertname": "VaultSealed", "severity": "critical", "namespace": "vault"},
				"annotations":  map[string]string{"summary": "Vault pod vault-0 is sealed"},
				"startsAt":     now.Add(-15 * time.Minute).Format(time.RFC3339),
				"generatorURL": "https://alertmanager.example/alerts/vault",
				"status":       map[string]string{"state": "active"},
			},
			{
				"labels":      map[string]string{"alertname": "LonghornVolumeDegraded", "severity": "warning", "namespace": "longhorn-system"},
				"annotations": map[string]string{"description": "Volume pvc-1 degraded"},
				"status":      map[string]string{"state": "active"},
			},
			{
				"labels":      map[string]string{"alertname": "Watchdog", "severity": "none", "namespace": "monitoring"},
				"annotations": map[string]string{"summary": "Always firing"},
				"status":      map[string]string{"state": "active"},
			},
			{
				"labels":      map[string]string{"alertname": "SuppressedCritical", "severity": "critical", "namespace": "apps"},
				"annotations": map[string]string{"summary": "Suppressed"},
				"status":      map[string]string{"state": "suppressed"},
			},
		})
	}))
	defer amServer.Close()

	amClient := &AlertmanagerClient{BaseURL: amServer.URL, HTTPClient: amServer.Client()}
	alerts, err := amClient.ListActiveAlerts(context.Background())
	if err != nil {
		t.Fatalf("ListActiveAlerts() error = %v", err)
	}
	if len(alerts) != 3 {
		t.Fatalf("expected 3 active alerts (suppressed excluded), got %d: %+v", len(alerts), alerts)
	}

	// K3s channels JSON (update.k3s.io format)
	channelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"v1.34","latest":"v1.34.9+k3s1"},{"id":"v1.35","latest":"v1.35.10+k3s1"},{"id":"v1.36","latest":"v1.36.2+k3s1"},{"id":"v1.37","latest":"v1.37.0+k3s1"}]}`))
	}))
	defer channelServer.Close()

	relClient := &K3sReleaseClient{
		FeedURL:        channelServer.URL,
		ReleaseBaseURL: "https://releases.example/k3s/tag",
		HTTPClient:     channelServer.Client(),
	}
	patchRel, err := relClient.LatestRelease(context.Background(), "v1.35.6+k3s1", ChannelPatch)
	if err != nil {
		t.Fatalf("LatestRelease(patch) error = %v", err)
	}
	if patchRel.LatestVersion != "v1.35.10+k3s1" {
		t.Fatalf("expected patch channel latest v1.35.10+k3s1, got %+v", patchRel)
	}
	if patchRel.ReleaseURL != "https://releases.example/k3s/tag/v1.35.10+k3s1" {
		t.Fatalf("unexpected release URL: %q", patchRel.ReleaseURL)
	}

	minorRel, err := relClient.LatestRelease(context.Background(), "v1.35.6+k3s1", ChannelMinor)
	if err != nil {
		t.Fatalf("LatestRelease(minor) error = %v", err)
	}
	if minorRel.LatestVersion != "v1.36.2+k3s1" {
		t.Fatalf("expected minor channel latest v1.36.2+k3s1 (+1 minor cap), got %+v", minorRel)
	}

	// GitHub Releases JSON format (skips prerelease & draft)
	ghRelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"tag_name":"v1.35.12+k3s1","html_url":"https://git.example/r/12","prerelease":true,"draft":false},
			{"tag_name":"v1.35.11+k3s1","html_url":"https://git.example/r/11","prerelease":false,"draft":true},
			{"tag_name":"v1.35.8+k3s1","html_url":"https://git.example/r/8","prerelease":false,"draft":false}
		]`))
	}))
	defer ghRelServer.Close()
	ghRelClient := &K3sReleaseClient{FeedURL: ghRelServer.URL, HTTPClient: ghRelServer.Client()}
	ghRel, err := ghRelClient.LatestRelease(context.Background(), "v1.35.6+k3s1", ChannelPatch)
	if err != nil {
		t.Fatalf("LatestRelease(github format) error = %v", err)
	}
	if ghRel.LatestVersion != "v1.35.8+k3s1" || ghRel.ReleaseURL != "https://git.example/r/8" {
		t.Fatalf("unexpected github release selection: %+v", ghRel)
	}
}

func TestEvaluateStatusReadinessSafetyGatesAndFailClosed(t *testing.T) {
	now := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)
	settings := DefaultSettings()

	healthyCluster := &ClusterSnapshot{
		CollectedAt: now,
		Nodes: []NodeStatus{
			{Name: "sjc-1-1", Ready: true, K3sVersion: "v1.35.6+k3s1", RebootRequired: true},
			{Name: "sjc-1-2", Ready: true, K3sVersion: "v1.35.6+k3s1"},
			{Name: "sjc-1-3", Ready: true, K3sVersion: "v1.35.6+k3s1"},
		},
		Kured:    KuredStatus{DaemonSetPresent: true, DesiredNumberScheduled: 3, NumberReady: 3, NodesPendingReboot: 1},
		Vault:    &WorkloadHealth{PodsTotal: 1, PodsReady: 1},
		Longhorn: &WorkloadHealth{PodsTotal: 3, PodsReady: 3},
		CNPG:     &CNPGHealth{ClustersTotal: 2, ClustersHealthy: 2, PodsTotal: 4, PodsReady: 4},
	}

	// 1. All gates pass -> Ready.
	snap := EvaluateStatus(
		now, settings, "v1.35.6+k3s1",
		healthyCluster, SourceOK,
		nil, SourceOK,
		&K3sReleaseInfo{LatestVersion: "v1.35.7+k3s1", Channel: ChannelPatch}, SourceOK,
		SourceOK,
	)
	if !snap.Readiness.ReadyForMaintenance || snap.Readiness.Status != ReadinessReady {
		t.Fatalf("expected Ready status, got %+v", snap.Readiness)
	}
	if !snap.K3s.UpdateAvailable || snap.K3s.VersionSkew || snap.K3s.LatestVersion != "v1.35.7+k3s1" {
		t.Fatalf("unexpected k3s version summary: %+v", snap.K3s)
	}
	if snap.Kured.NodesPendingReboot != 1 {
		t.Fatalf("expected 1 node pending reboot, got %d", snap.Kured.NodesPendingReboot)
	}

	// 2. Fail closed when cluster & Alertmanager telemetry are unavailable.
	degraded := EvaluateStatus(
		now, settings, "v1.35.6+k3s1",
		nil, SourceUnavailable,
		nil, SourceUnavailable,
		nil, SourceUnconfigured,
		SourceOK,
	)
	if degraded.Readiness.ReadyForMaintenance || degraded.Readiness.Status != ReadinessDegraded {
		t.Fatalf("expected fail-closed degraded readiness when sources unavailable, got %+v", degraded.Readiness)
	}
	if len(degraded.Readiness.BlockingReasons) != 5 {
		t.Fatalf("expected all 5 enabled gates blocking when telemetry unavailable, got %+v", degraded.Readiness.BlockingReasons)
	}

	// 3. Vault sealed alert + version skew -> Blocked, while disabled CNPG gate does not block.
	settingsDisabledCNPG := settings
	settingsDisabledCNPG.SafetyGates.RequireCNPGHealthy = false
	skewed := *healthyCluster
	skewed.Nodes = []NodeStatus{
		{Name: "sjc-1-1", Ready: true, K3sVersion: "v1.35.5+k3s1"},
		{Name: "sjc-1-2", Ready: true, K3sVersion: "v1.35.6+k3s1"},
	}
	skewed.CNPG = &CNPGHealth{ClustersTotal: 1, ClustersHealthy: 0, UnhealthyClusters: []string{"keycloak/keycloak-db"}}

	blocked := EvaluateStatus(
		now, settingsDisabledCNPG, "v1.35.6+k3s1",
		&skewed, SourceOK,
		[]ActiveAlert{{Name: "VaultSealed", Severity: "critical", Namespace: "vault", Summary: "Vault sealed"}}, SourceOK,
		nil, SourceUnconfigured,
		SourceOK,
	)
	if blocked.Readiness.ReadyForMaintenance || blocked.Readiness.Status != ReadinessBlocked {
		t.Fatalf("expected blocked status on VaultSealed alert, got %+v", blocked.Readiness)
	}
	if !blocked.K3s.VersionSkew || blocked.K3s.MinVersion != "v1.35.5+k3s1" || blocked.K3s.MaxVersion != "v1.35.6+k3s1" || !blocked.K3s.UpdateAvailable {
		t.Fatalf("expected version skew detected, got %+v", blocked.K3s)
	}
	for _, g := range blocked.SafetyGates {
		if g.ID == "cnpg_healthy" && g.Status != GateStatusDisabled {
			t.Fatalf("expected disabled cnpg_healthy gate, got %+v", g)
		}
		if g.ID == "vault_unsealed" && g.Status != GateStatusFail {
			t.Fatalf("expected failing vault_unsealed gate, got %+v", g)
		}
	}
}

func TestConfigValidationBlocksUnsafeEndpointsAndDeniedPaths(t *testing.T) {
	valid := Config{
		RepoURL:         "https://github.com/acme/infra",
		BaseBranch:      "main",
		BranchPrefix:    "sre-fix/",
		ConfigPath:      "data/configs/cluster.yml",
		TokenEnv:        "SRE_GITOPS_TOKEN",
		AlertmanagerURL: "http://alertmanager.monitoring.svc:9093",
		K3sReleaseURL:   "https://update.k3s.io/v1-release/channels",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid config to pass, got %v", err)
	}

	invalids := []Config{
		{RepoURL: "http://github.com/acme/infra"},
		{RepoURL: "https://github.com/only-owner"},
		{RepoURL: "https://github.com/acme/infra", ConfigPath: "data/.vault/secrets.yml"},
		{RepoURL: "https://github.com/acme/infra", ConfigPath: "../outside.yml"},
		{RepoURL: "https://github.com/acme/infra", ConfigPath: "/etc/passwd"},
		{RepoURL: "https://github.com/acme/infra", ConfigPath: "data/configs/../../secret.yml"},
		{RepoURL: "https://github.com/acme/infra", ConfigPath: `data\configs\cluster.yml`},
		{RepoURL: "https://github.com/acme/infra", TokenEnv: "BAD ENV!"},
		{RepoURL: "https://github.com/acme/infra", K3sReleaseURL: "http://insecure.example/releases"},
	}
	for i, bad := range invalids {
		if err := bad.Validate(); err == nil {
			t.Fatalf("case %d: expected Config.Validate() error for %+v", i, bad)
		}
	}
}

func TestServiceGitOpsDryRunPRCreateUpdateConflictAndGitHubAppAuth(t *testing.T) {
	// Generate a real ephemeral RSA key to test GitHubAppTokenProvider end-to-end.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	}))

	const initialClusterYAML = `# Managed GitOps cluster config
cluster:
  system:
    timezone: "America/Los_Angeles"
  k3s:
    version: v1.35.6+k3s1
`

	var (
		mu              sync.Mutex
		filesByRef      = map[string]string{"main": initialClusterYAML}
		shaByRef        = map[string]string{"main": "sha-main-1"}
		branchExists    = map[string]bool{"main": true}
		writeCalls      = 0
		prNumber        = 0
		prState         = ""
		prTitle         = ""
		prBody          = ""
		prUpdateCount   = 0
		forceConflictOn = false
	)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		// GitHub App installation token minting endpoint
		if r.Method == http.MethodPost && r.URL.Path == "/app/installations/999/access_tokens" {
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				http.Error(w, "missing jwt", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_real_installation_token_123",
				"expires_at": time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
			})
			return
		}

		if r.Header.Get("Authorization") != "Bearer ghs_real_installation_token_123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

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
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": map[string]string{"sha": "commit-main-head"},
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/myk3s/git/ref/heads/"):
			branch := strings.TrimPrefix(r.URL.Path, "/repos/acme/myk3s/git/ref/heads/")
			if !branchExists[branch] {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": map[string]string{"sha": "commit-branch-head"},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/git/refs":
			writeCalls++
			var req struct {
				Ref string `json:"ref"`
				SHA string `json:"sha"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			b := strings.TrimPrefix(req.Ref, "refs/heads/")
			branchExists[b] = true
			filesByRef[b] = filesByRef["main"]
			shaByRef[b] = shaByRef["main"]
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": req.Ref})

		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			writeCalls++
			if forceConflictOn {
				http.Error(w, "sha mismatch", http.StatusConflict)
				return
			}
			var req struct {
				Message string `json:"message"`
				Content string `json:"content"`
				Branch  string `json:"branch"`
				SHA     string `json:"sha"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.SHA != shaByRef[req.Branch] {
				http.Error(w, "stale sha", http.StatusConflict)
				return
			}
			decoded, err := base64.StdEncoding.DecodeString(req.Content)
			if err != nil {
				http.Error(w, "bad base64", http.StatusBadRequest)
				return
			}
			filesByRef[req.Branch] = string(decoded)
			shaByRef[req.Branch] = "sha-branch-updated"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"commit": map[string]string{"sha": "commit-new-123"},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/pulls":
			if prNumber == 0 {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"number":   prNumber,
				"state":    prState,
				"html_url": "https://github.com/acme/myk3s/pull/42",
				"draft":    false,
				"head":     map[string]string{"ref": "sre-fix/auto-maintenance-settings"},
			}})

		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/pulls":
			writeCalls++
			var req struct {
				Title string `json:"title"`
				Body  string `json:"body"`
				Head  string `json:"head"`
				Base  string `json:"base"`
				Draft bool   `json:"draft"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			prNumber = 42
			prState = "open"
			prTitle = req.Title
			prBody = req.Body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   prNumber,
				"state":    prState,
				"html_url": "https://github.com/acme/myk3s/pull/42",
				"draft":    req.Draft,
			})

		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/myk3s/pulls/42":
			writeCalls++
			prUpdateCount++
			var req struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			prTitle = req.Title
			prBody = req.Body
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 42, "state": "open"})

		default:
			http.Error(w, "unhandled "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ghServer.Close()

	// Real HTTP cluster status endpoint
	clusterServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cluster-read-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ClusterSnapshot{
			CollectedAt: time.Now().UTC(),
			Nodes:       []NodeStatus{{Name: "sjc-1-1", Ready: true, K3sVersion: "v1.35.6+k3s1"}},
			Kured:       KuredStatus{DaemonSetPresent: true, DesiredNumberScheduled: 1, NumberReady: 1},
			Vault:       &WorkloadHealth{PodsTotal: 1, PodsReady: 1},
			Longhorn:    &WorkloadHealth{PodsTotal: 2, PodsReady: 2},
			CNPG:        &CNPGHealth{ClustersTotal: 1, ClustersHealthy: 1, PodsTotal: 2, PodsReady: 2},
		})
	}))
	defer clusterServer.Close()

	svc, err := NewServiceFromConfig(Config{
		RepoURL:                 "https://github.com/acme/myk3s",
		APIBaseURL:              ghServer.URL,
		BaseBranch:              "main",
		BranchPrefix:            "sre-fix/",
		ConfigPath:              "data/configs/cluster.yml",
		GitHubAppID:             "12345",
		GitHubAppInstallationID: "999",
		GitHubAppPrivateKey:     pemKey,
		ClusterStatusURL:        clusterServer.URL,
		ClusterStatusToken:      "cluster-read-tok",
	}, nil, ghServer.Client())
	if err != nil {
		t.Fatalf("NewServiceFromConfig() error = %v", err)
	}

	ctx := context.Background()

	// 1. GetSettings reads cluster.yml and returns defaults + k3s version.
	gotSettings, err := svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings() error = %v", err)
	}
	if gotSettings.Source.Configured || gotSettings.Source.ConfiguredK3sVersion != "v1.35.6+k3s1" {
		t.Fatalf("unexpected initial settings source: %+v", gotSettings.Source)
	}

	// 2. Dry-run returns structured diff and makes ZERO GitHub write requests.
	desired := DefaultSettings()
	desired.OSUpdates.RebootDays = []string{"su", "we"}
	desired.K3sUpgrade.ApprovalMode = ApprovalModePatchCVE

	dryResp, err := svc.UpdateSettings(ctx, "ops@example.com", UpdateSettingsRequest{Settings: desired}, true)
	if err != nil {
		t.Fatalf("UpdateSettings(dryRun) error = %v", err)
	}
	if !dryResp.DryRun || !dryResp.Changed || dryResp.PR != nil {
		t.Fatalf("unexpected dry-run response: %+v", dryResp)
	}
	if !strings.Contains(dryResp.Diff, `+      approval_mode: "auto-merge-patch-cve"`) {
		t.Fatalf("expected canonical approval_mode in dry-run diff:\n%s", dryResp.Diff)
	}
	mu.Lock()
	wc := writeCalls
	mu.Unlock()
	if wc != 0 {
		t.Fatalf("dry-run performed %d GitHub write calls; expected 0", wc)
	}

	// 3. Live apply creates branch, commits cluster.yml preserving comments, opens PR #42.
	liveResp, err := svc.UpdateSettings(ctx, "ops@example.com", UpdateSettingsRequest{Settings: desired}, false)
	if err != nil {
		t.Fatalf("UpdateSettings(live) error = %v", err)
	}
	if liveResp.DryRun || !liveResp.Changed || liveResp.PR == nil || liveResp.PR.Number != 42 || liveResp.PR.Updated {
		t.Fatalf("unexpected live PR response: %+v", liveResp)
	}
	mu.Lock()
	committed := filesByRef["sre-fix/auto-maintenance-settings"]
	gotTitle, gotBody := prTitle, prBody
	mu.Unlock()
	if !strings.Contains(committed, "# Managed GitOps cluster config") || !strings.Contains(committed, "auto-merge-patch-cve") {
		t.Fatalf("committed cluster.yml missing expected content:\n%s", committed)
	}
	if !strings.Contains(gotTitle, "auto-maintenance") || !strings.Contains(gotBody, "ops@example.com") {
		t.Fatalf("unexpected PR metadata: title=%q body=%q", gotTitle, gotBody)
	}

	// 4. Subsequent update while PR #42 is open reuses PR #42 instead of opening a duplicate.
	desired2 := desired
	desired2.K3sUpgrade.Concurrency = 2
	liveResp2, err := svc.UpdateSettings(ctx, "ops@example.com", UpdateSettingsRequest{Settings: desired2}, false)
	if err != nil {
		t.Fatalf("UpdateSettings(update existing PR) error = %v", err)
	}
	if liveResp2.PR == nil || liveResp2.PR.Number != 42 || !liveResp2.PR.Updated {
		t.Fatalf("expected existing PR #42 to be updated, got %+v", liveResp2.PR)
	}
	mu.Lock()
	updates := prUpdateCount
	mu.Unlock()
	if updates != 1 {
		t.Fatalf("expected 1 PR PATCH call, got %d", updates)
	}

	// 5. GetSettings now sees the open PR.
	afterSettings, err := svc.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings(after PR) error = %v", err)
	}
	if afterSettings.Source.OpenPR == nil || afterSettings.Source.OpenPR.Number != 42 {
		t.Fatalf("expected open PR #42 in settings source, got %+v", afterSettings.Source.OpenPR)
	}

	// 6. Upstream 409 maps cleanly to ErrConflict.
	mu.Lock()
	forceConflictOn = true
	mu.Unlock()
	desired3 := desired2
	desired3.K3sUpgrade.Concurrency = 3
	if _, err := svc.UpdateSettings(ctx, "ops@example.com", UpdateSettingsRequest{Settings: desired3}, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on GitHub 409, got %v", err)
	}

	// 7. GetStatus works via HTTPClusterStatusClient + GitOps.
	status, err := svc.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if status.Sources.Kubernetes != SourceOK || status.Sources.GitOps != SourceOK {
		t.Fatalf("unexpected source status map: %+v", status.Sources)
	}
	if len(status.Nodes) != 1 || status.K3s.ConfiguredVersion != "v1.35.6+k3s1" {
		t.Fatalf("unexpected status snapshot: %+v", status)
	}
}

func TestEvaluateStatusRecognizesMyk3sPrometheusSafetyGateAlertsAndIgnoresBenignSignals(t *testing.T) {
	now := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)
	settings := DefaultSettings()
	healthyCluster := &ClusterSnapshot{
		CollectedAt: now,
		Nodes:       []NodeStatus{{Name: "sjc-1-1", Ready: true, K3sVersion: "v1.35.6+k3s1"}},
		Kured:       KuredStatus{DaemonSetPresent: true, DesiredNumberScheduled: 1, NumberReady: 1},
		Vault:       &WorkloadHealth{PodsTotal: 1, PodsReady: 1},
		Longhorn:    &WorkloadHealth{PodsTotal: 3, PodsReady: 3},
		CNPG:        &CNPGHealth{ClustersTotal: 1, ClustersHealthy: 1, PodsTotal: 2, PodsReady: 2},
	}

	// 1. Watchdog, InfoInhibitor, and AutoRebootDisabled must never block maintenance.
	benign := EvaluateStatus(
		now, settings, "v1.35.6+k3s1",
		healthyCluster, SourceOK,
		[]ActiveAlert{
			{Name: "Watchdog", Severity: "critical"},
			{Name: "InfoInhibitor", Severity: "critical"},
			{Name: "AutoRebootDisabled", Severity: "info", Labels: map[string]string{"maintenance_gate": "true"}},
		}, SourceOK,
		nil, SourceUnconfigured, SourceOK,
	)
	if !benign.Readiness.ReadyForMaintenance || len(benign.BlockingAlerts) != 0 {
		t.Fatalf("benign/control alerts should not block maintenance: readiness=%+v alerts=%+v", benign.Readiness, benign.BlockingAlerts)
	}

	// 2. CNPGInstanceNotReady (warning) and AutoMaintenanceCriticalAlertFiring (info + maintenance_gate=true) must block!
	blocked := EvaluateStatus(
		now, settings, "v1.35.6+k3s1",
		healthyCluster, SourceOK,
		[]ActiveAlert{
			{Name: "CNPGInstanceNotReady", Severity: "warning", Labels: map[string]string{"maintenance_gate": "true"}, Summary: "DB pod not ready"},
			{Name: "AutoMaintenanceCriticalAlertFiring", Severity: "info", Labels: map[string]string{"maintenance_gate": "true"}, Summary: "Critical alert firing"},
		}, SourceOK,
		nil, SourceUnconfigured, SourceOK,
	)
	if blocked.Readiness.ReadyForMaintenance || blocked.Readiness.Status != ReadinessBlocked {
		t.Fatalf("expected CNPGInstanceNotReady + AutoMaintenanceCriticalAlertFiring to block, got %+v", blocked.Readiness)
	}
	if len(blocked.BlockingAlerts) != 2 {
		t.Fatalf("expected 2 blocking alerts, got %+v", blocked.BlockingAlerts)
	}
	gateStates := map[string]string{}
	for _, g := range blocked.SafetyGates {
		gateStates[g.ID] = g.Status
	}
	if gateStates["cnpg_healthy"] != GateStatusFail || gateStates["critical_alerts_clear"] != GateStatusFail {
		t.Fatalf("expected cnpg_healthy and critical_alerts_clear gates to fail, got %+v", gateStates)
	}
}

func TestGitOpsResetsStaleClosedBranchAndMaps422PRRaceToConflict(t *testing.T) {
	const baseYAML = "cluster:\n  k3s:\n    version: v1.35.6+k3s1\n"
	var (
		mu             sync.Mutex
		branchReset    bool
		forceResetBody map[string]any
		prCreateStatus = http.StatusCreated
	)

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":      "sha-main-fresh",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(baseYAML)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/pulls":
			// No open PR (previous PR was merged/closed leaving a stale branch behind).
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/git/ref/heads/sre-fix/auto-maintenance-settings":
			// Stale branch still exists on remote.
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "old-merged-tip"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/myk3s/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "fresh-main-head"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/myk3s/git/refs/heads/sre-fix/auto-maintenance-settings":
			branchReset = true
			_ = json.NewDecoder(r.Body).Decode(&forceResetBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "fresh-main-head"}})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/myk3s/contents/data/configs/cluster.yml":
			var req struct {
				SHA string `json:"sha"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.SHA != "sha-main-fresh" {
				http.Error(w, "stale sha", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]string{"sha": "commit-new"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/myk3s/pulls":
			if prCreateStatus == http.StatusUnprocessableEntity {
				http.Error(w, "pull request already exists", http.StatusUnprocessableEntity)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 99, "state": "open", "html_url": "https://github.com/acme/myk3s/pull/99"})
		default:
			http.Error(w, "unhandled "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ghServer.Close()

	svc, err := NewServiceFromConfig(Config{
		RepoURL:    "https://github.com/acme/myk3s",
		APIBaseURL: ghServer.URL,
		Token:      "tok",
	}, nil, ghServer.Client())
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.UpdateSettings(context.Background(), "ops", UpdateSettingsRequest{Settings: DefaultSettings()}, false)
	if err != nil {
		t.Fatalf("UpdateSettings(stale branch) error = %v", err)
	}
	if res.PR == nil || res.PR.Number != 99 {
		t.Fatalf("expected PR #99 created after resetting stale branch, got %+v", res.PR)
	}
	mu.Lock()
	if !branchReset || forceResetBody["sha"] != "fresh-main-head" || forceResetBody["force"] != true {
		t.Fatalf("expected stale branch force-reset to fresh-main-head, got reset=%v body=%+v", branchReset, forceResetBody)
	}
	prCreateStatus = http.StatusUnprocessableEntity
	mu.Unlock()

	if _, err := svc.UpdateSettings(context.Background(), "ops", UpdateSettingsRequest{Settings: DefaultSettings()}, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on 422 PR race, got %v", err)
	}
}
