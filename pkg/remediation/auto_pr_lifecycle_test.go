package remediation

import (
	"testing"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

func TestAutoPRLifecycleDedupAndStaleResolution(t *testing.T) {
	eng := NewEngine(nil)
	defer eng.Close()

	issue := &scanner.Issue{
		ID:        "pdb-ohc-pg-primary",
		Namespace: "ohc",
		Kind:      "PodDisruptionBudget",
		Name:      "ohc-pg-primary",
		Severity:  scanner.SeverityMedium,
		Category:  scanner.CategoryPDBDisruptionsBlocked,
		Summary:   "Single-replica PDB blocks node drain",
	}
	diag := &triage.Diagnosis{
		IssueID:         issue.ID,
		Summary:         "Disable single-replica PDB",
		RootCause:       "minAvailable=1 with 1 replica blocks drain",
		Severity:        scanner.SeverityMedium,
		RemediationPlan: "Update Helm values",
		ActionType:      triage.ActionGitOpsPR,
		ProposedCommand: "# open GitOps PR via sre-gitops-pr",
		GitOpsPatch:     "--- a/apps/ohc/values.yaml\n+++ b/apps/ohc/values.yaml",
		ConfidenceScore: 0.9,
		AgentHarness:    "codex",
	}

	prop, err := eng.CreateProposalForActor(issue, diag, "sre-auto-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor() error = %v", err)
	}

	// Transition pending -> completed with open draft PR
	opened, err := eng.RecordPROpened(prop.ID, "sre-auto-pr", "myk3s", "sre-fix/pdb-ohc-1234", "https://github.com/org/myk3s/pull/55", 55, true, "Opened draft PR #55")
	if err != nil {
		t.Fatalf("RecordPROpened() error = %v", err)
	}
	if opened.Status != StatusCompleted || opened.PRState != "draft" || opened.PRNumber != 55 {
		t.Fatalf("unexpected opened proposal: status=%s pr_state=%s pr_num=%d", opened.Status, opened.PRState, opened.PRNumber)
	}
	if len(eng.ListOpenAutoPRs()) != 1 {
		t.Fatalf("expected 1 open auto PR, got %d", len(eng.ListOpenAutoPRs()))
	}

	// Creating another proposal for the same issue must deduplicate against the open PR
	dup, err := eng.CreateProposalForActor(issue, diag, "sre-auto-solver")
	if err != nil {
		t.Fatalf("dedup CreateProposalForActor() error = %v", err)
	}
	if dup.ID != opened.ID {
		t.Fatalf("expected dedup to return existing open-PR proposal %s, got %s", opened.ID, dup.ID)
	}

	// Close the PR when issue resolves
	closed, err := eng.MarkPRClosed(opened.ID, "sre-auto-pr", "issue resolved")
	if err != nil {
		t.Fatalf("MarkPRClosed() error = %v", err)
	}
	if closed.Status != StatusStale || closed.PRState != "closed" || closed.PRClosedAt == nil {
		t.Fatalf("unexpected closed state: status=%s pr_state=%s", closed.Status, closed.PRState)
	}
	if len(eng.ListOpenAutoPRs()) != 0 {
		t.Fatalf("expected 0 open auto PRs after close, got %d", len(eng.ListOpenAutoPRs()))
	}

	// ResolveStalePending cleans up disappeared pending proposals
	issue2 := &scanner.Issue{
		ID:        "pod-stale-1",
		Namespace: "apps",
		Kind:      "Pod",
		Name:      "worker-1",
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryCrashLoop,
		Summary:   "CrashLoopBackOff",
	}
	diag2 := &triage.Diagnosis{
		IssueID:         issue2.ID,
		Summary:         "Fix crash",
		RootCause:       "Bad env",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Update config",
		ActionType:      triage.ActionGitOpsPR,
		ProposedCommand: "# open GitOps PR via sre-gitops-pr",
		GitOpsPatch:     "diff",
		ConfidenceScore: 0.85,
	}
	p2, err := eng.CreateProposalForActor(issue2, diag2, "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(issue2) error = %v", err)
	}
	resolved, err := eng.ResolveStalePending(map[string]bool{}, map[string]bool{}, map[string]bool{}, "scanner")
	if err != nil {
		t.Fatalf("ResolveStalePending() error = %v", err)
	}
	if len(resolved) != 1 || resolved[0].ID != p2.ID || resolved[0].Status != StatusStale {
		t.Fatalf("expected p2 to transition to STALE, got %+v", resolved)
	}
}
