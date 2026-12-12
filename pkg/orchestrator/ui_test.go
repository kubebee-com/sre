package orchestrator

import (
	"io/fs"
	"os/exec"
	"strings"
	"testing"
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
