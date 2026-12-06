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
	indexText := string(indexBytes)
	styleText := string(styleBytes)
	for _, marker := range []string{
		`name="description"`,
		`name="color-scheme"`,
		`name="theme-color"`,
		`<link rel="icon" type="image/svg+xml"`,
		`href="#main-content"`,
		`id="main-content"`,
		`type="button" id="refresh"`,
		`type="button" id="investigate"`,
	} {
		if !strings.Contains(indexText, marker) {
			t.Errorf("orchestrator index.html missing modern web spec marker %q", marker)
		}
	}
	for _, marker := range []string{
		`scrollbar-gutter:stable`,
		`prefers-reduced-motion:reduce`,
		`content-visibility:auto`,
		`touch-action:manipulation`,
		`font-variant-numeric:tabular-nums`,
	} {
		if !strings.Contains(styleText, marker) {
			t.Errorf("orchestrator style.css missing modern web spec marker %q", marker)
		}
	}
}
