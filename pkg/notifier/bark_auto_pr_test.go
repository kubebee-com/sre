package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

func TestBarkNotifyPROpenedLinksDirectlyToGitHubPR(t *testing.T) {
	var captured barkMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &captured)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"code":200,"message":"success"}`)
	}))
	defer srv.Close()

	bn := NewBarkNotifier(BarkOptions{
		URL:                  srv.URL + "/device-key-test",
		PublicURL:            "https://sre.kubebee.com",
		allowLoopbackForTest: true,
	})
	prop := &remediation.Proposal{
		ID:        "prop-42",
		Namespace: "ohc",
		Kind:      "PodDisruptionBudget",
		Name:      "ohc-pg-primary",
		Status:    remediation.StatusCompleted,
		PRURL:     "https://github.com/org/myk3s/pull/101",
		PRNumber:  101,
		PRRepo:    "myk3s",
		PRBranch:  "sre-fix/pdb-ohc-1234",
		PRDraft:   true,
		Diagnosis: &triage.Diagnosis{
			Summary:          "Disable single-replica PDB",
			RootCause:        "Single-replica PDB blocks Kured node drains",
			Severity:         scanner.SeverityHigh,
			VerificationPlan: "helm template apps/ohc",
		},
	}

	if err := bn.NotifyPROpened(context.Background(), prop); err != nil {
		t.Fatalf("NotifyPROpened() error = %v", err)
	}
	if captured.URL != "https://github.com/org/myk3s/pull/101" {
		t.Fatalf("Bark URL = %q, want direct GitHub PR URL", captured.URL)
	}
	if !strings.Contains(captured.Title, "[Draft PR #101]") {
		t.Fatalf("Bark Title = %q, want [Draft PR #101]", captured.Title)
	}
	if !strings.Contains(captured.Body, "Repo: myk3s") || !strings.Contains(captured.Body, "sre-fix/pdb-ohc-1234") {
		t.Fatalf("Bark Body missing repo/branch info: %q", captured.Body)
	}
	if captured.Level != "timeSensitive" {
		t.Fatalf("Bark Level = %q, want timeSensitive for HIGH severity", captured.Level)
	}
}
