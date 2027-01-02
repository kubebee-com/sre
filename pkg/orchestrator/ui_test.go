package orchestrator

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/kubebee-com/sre/pkg/webhttp"
)

func TestFeedbackUIContracts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for executable UI contract")
	}
	output, err := exec.Command(node, "static/testdata/feedback.js").CombinedOutput()
	if err != nil {
		t.Fatalf("UI contract: %v\n%s", err, output)
	}
}

func TestReconciliationUIContracts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for executable UI contract")
	}
	output, err := exec.Command(node, "static/testdata/reconcile.js").CombinedOutput()
	if err != nil {
		t.Fatalf("UI contract: %v\n%s", err, output)
	}
}

func TestOrchestratorModernWebSpecContracts(t *testing.T) {
	indexBytes, err := fs.ReadFile(assets, "static/index.html")
	if err != nil {
		t.Fatalf("read orchestrator index.html: %v", err)
	}
	styleBytes, err := fs.ReadFile(assets, "static/style.css")
	if err != nil {
		t.Fatalf("read orchestrator style.css: %v", err)
	}
	appBytes, err := fs.ReadFile(assets, "static/app.js")
	if err != nil {
		t.Fatalf("read orchestrator app.js: %v", err)
	}
	indexText := string(indexBytes)
	styleText := string(styleBytes)
	appText := string(appBytes)
	for _, marker := range []string{
		`name="text-scale" content="scale"`,
		`name="description"`,
		`name="color-scheme"`,
		`name="theme-color"`,
		`<link rel="icon" type="image/svg+xml"`,
		`href="#main-content"`,
		`id="main-content"`,
		`type="button" id="refresh"`,
		`type="button" id="investigate"`,
		`id="auth-login-link"`,
		`id="auth-user"`,
		`id="auth-logout"`,
	} {
		if !strings.Contains(indexText, marker) {
			t.Errorf("orchestrator index.html missing modern web spec / auth marker %q", marker)
		}
	}
	for _, marker := range []string{
		`scrollbar-gutter:stable`,
		`prefers-reduced-motion:reduce`,
		`content-visibility:auto`,
		`touch-action:manipulation`,
		`font-variant-numeric:tabular-nums`,
		`prefers-color-scheme: dark`,
		`[hidden] { display: none !important; }`,
		`#operations:empty, #notifications:empty { display: none; }`,
		`:user-invalid`,
		`@media (pointer: coarse)`,
		`min-block-size: 44px`,
		`#0066eb`,
		`#3b8eff`,
	} {
		if !strings.Contains(styleText, marker) {
			t.Errorf("orchestrator style.css missing modern web spec / UniFi marker %q", marker)
		}
	}
	for _, marker := range []string{
		`auth-login-link`,
		`auth-user`,
		`auth-logout`,
		`/api/logout`,
	} {
		if !strings.Contains(appText, marker) {
			t.Errorf("orchestrator app.js missing auth UI marker %q", marker)
		}
	}
}

func TestAutoMaintenanceUIContracts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for executable UI contract")
	}
	output, err := exec.Command(node, "static/testdata/maintenance.js").CombinedOutput()
	if err != nil {
		t.Fatalf("auto-maintenance UI contract: %v\n%s", err, output)
	}
}

func TestUniFiNavigationUIContracts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for executable UI contract")
	}
	output, err := exec.Command(node, "static/testdata/navigation.js").CombinedOutput()
	if err != nil {
		t.Fatalf("UniFi navigation UI contract: %v\n%s", err, output)
	}
}

func TestUniFiAndAutoMaintenanceStaticContracts(t *testing.T) {
	indexBytes, err := fs.ReadFile(assets, "static/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	styleBytes, err := fs.ReadFile(assets, "static/style.css")
	if err != nil {
		t.Fatalf("read style.css: %v", err)
	}
	appBytes, err := fs.ReadFile(assets, "static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	orchBytes, err := fs.ReadFile(assets, "static/orchestrator.js")
	if err != nil {
		t.Fatalf("read orchestrator.js: %v", err)
	}

	indexText := string(indexBytes)
	styleText := string(styleBytes)
	appText := string(appBytes)
	orchText := string(orchBytes)

	// Strict CSP & clean-room assertions
	for _, forbidden := range []struct {
		name, haystack, needle string
	}{
		{"inline style tag", indexText, "<style"},
		{"inline style attribute", indexText, " style="},
		{"duplicate switch label wrapper", indexText, `<label class="switch">`},
		{"google fonts CDN in HTML", indexText, "fonts.googleapis.com"},
		{"google fonts CDN in CSS", styleText, "fonts.googleapis.com"},
		{"gstatic CDN in CSS", styleText, "fonts.gstatic.com"},
		{"innerHTML in app.js", appText, "innerHTML"},
		{"innerHTML in orchestrator.js", orchText, "innerHTML"},
		{"idle setInterval in app.js", appText, "setInterval"},
		{"idle setInterval in orchestrator.js", orchText, "setInterval"},
	} {
		if strings.Contains(forbidden.haystack, forbidden.needle) {
			t.Errorf("forbidden pattern %s (%q) detected", forbidden.name, forbidden.needle)
		}
	}

	inlineEventRe := regexp.MustCompile(`\son[a-z]+\s*=`)
	if inlineEventRe.MatchString(indexText) {
		t.Errorf("index.html contains inline event handler violating strict CSP")
	}
	inlineScriptRe := regexp.MustCompile(`(?i)<script(?:\s+[^>]*)?>\s*[^<\s]`)
	if inlineScriptRe.MatchString(indexText) {
		t.Errorf("index.html contains inline script body violating strict CSP")
	}

	// Required UniFi navigation & Auto-Maintenance UI structural markers
	for _, marker := range []string{
		`id="side-rail"`,
		`aria-label="Primary navigation"`,
		`id="nav-toggle"`,
		`id="nav-incidents"`,
		`id="nav-approvals"`,
		`id="nav-maintenance"`,
		`id="nav-health"`,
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
		`id="maint-preview"`,
		`id="maint-apply"`,
		`id="maint-open-pr-banner"`,
		`data-value="pr"`,
		`data-day="su"`,
	} {
		if !strings.Contains(indexText, marker) {
			t.Errorf("index.html missing UniFi / Auto-Maintenance marker %q", marker)
		}
	}

	for _, marker := range []string{
		`#006fff`,
		`data-theme="dark"`,
		`.side-rail`,
		`.status-strip`,
		`.settings-card`,
		`.switch-track`,
		`.day-pill`,
		`.segmented`,
		`.save-bar`,
	} {
		if !strings.Contains(styleText, marker) {
			t.Errorf("style.css missing UniFi / Auto-Maintenance styling marker %q", marker)
		}
	}

	for _, endpoint := range []string{
		`/api/v1/maintenance/status`,
		`/api/v1/maintenance/settings`,
		`dry_run`,
		`unattended_upgrades_enabled`,
		`auto_reboot_enabled`,
		`reboot_days`,
		`validation_errors`,
		`resetMaintenanceState`,
	} {
		if !strings.Contains(orchText, endpoint) {
			t.Errorf("orchestrator.js missing Auto-Maintenance REST API endpoint marker %q", endpoint)
		}
	}
}

func TestEmbeddedStaticAssetsServeCleanly(t *testing.T) {
	files, err := fs.Sub(assets, "static")
	if err != nil {
		t.Fatalf("fs.Sub static: %v", err)
	}
	handler := webhttp.NewEmbeddedStaticHandler(files, "public, no-cache")
	for _, tc := range []struct {
		path        string
		wantTypeSub string
		wantBodySub string
	}{
		{"/", "text/html", `id="view-maintenance"`},
		{"/style.css", "text/css", `.side-rail`},
		{"/app.js", "javascript", `setActiveView`},
		{"/orchestrator.js", "javascript", `/api/v1/maintenance/settings`},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got status %d want 200", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantTypeSub) {
			t.Errorf("GET %s: Content-Type %q does not contain %q", tc.path, ct, tc.wantTypeSub)
		}
		if !strings.Contains(rec.Body.String(), tc.wantBodySub) {
			t.Errorf("GET %s: body missing expected marker %q", tc.path, tc.wantBodySub)
		}
	}
}
