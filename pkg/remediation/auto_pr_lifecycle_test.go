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

func TestAutoPRControllerCategoryDedupAndDurableOnceNotification(t *testing.T) {
	storeDir := t.TempDir()
	store1, err := NewFileProposalStore(storeDir)
	if err != nil {
		t.Fatalf("NewFileProposalStore() error = %v", err)
	}
	eng1 := NewEngineWithOptions(nil, EngineOptions{Store: store1})

	issueA := &scanner.Issue{
		ID:        "falco-log-a",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-4q2fp",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryPodLogError,
		Summary:   "First error snippet",
		Details:   "error code 1001",
	}
	issueB := &scanner.Issue{
		ID:        "falco-log-b",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-9x2ab",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryPodLogError,
		Summary:   "Second completely different error snippet",
		Details:   "error code 2002",
	}
	diag := &triage.Diagnosis{
		IssueID:         issueA.ID,
		Summary:         "Tune Falco rule",
		RootCause:       "Noisy CSI notice",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Add rule exception",
		ActionType:      triage.ActionGitOpsPR,
		ProposedCommand: "# open GitOps PR via sre-gitops-pr",
		GitOpsPatch:     "--- a/apps/falco/values.yaml\n+++ b/apps/falco/values.yaml",
		ConfidenceScore: 0.9,
		AgentHarness:    "codex",
	}

	propA, err := eng1.CreateProposalForActor(issueA, diag, "sre-auto-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(issueA) error = %v", err)
	}
	opened, err := eng1.RecordPROpened(propA.ID, "sre-auto-pr", "myk3s", "sre-fix/podlogerror-falco-falco-a1b2c3d4", "https://github.com/org/myk3s/pull/1", 1, true, "Opened draft PR #1")
	if err != nil {
		t.Fatalf("RecordPROpened() error = %v", err)
	}
	revBeforeNotify := opened.Revision

	// Freshly opened PR has not been notified yet.
	if eng1.AlreadyNotifiedForIssueOrPR(opened) {
		t.Fatal("freshly opened PR should not be marked already notified before MarkNotified")
	}
	if err := eng1.MarkNotified(opened.ID); err != nil {
		t.Fatalf("MarkNotified() error = %v", err)
	}
	reloaded, ok := eng1.GetProposal(opened.ID)
	if !ok || reloaded.NotifiedAt == nil || reloaded.NotifiedAt.IsZero() {
		t.Fatalf("expected durable NotifiedAt after MarkNotified, got %+v", reloaded)
	}
	if reloaded.Revision != revBeforeNotify {
		t.Fatalf("MarkNotified must not bump Revision (want %d, got %d)", revBeforeNotify, reloaded.Revision)
	}

	// Sibling DaemonSet pod with a different PodLogError signature MUST deduplicate to propA!
	diagB := *diag
	diagB.IssueID = issueB.ID
	dupB, err := eng1.CreateProposalForActor(issueB, &diagB, "sre-auto-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(issueB) error = %v", err)
	}
	if dupB.ID != opened.ID {
		t.Fatalf("expected sibling DaemonSet pod to deduplicate to %s, got %s", opened.ID, dupB.ID)
	}
	_ = eng1.Close()

	// Simulate sre-agent restart by opening a fresh FileProposalStore & Engine from storeDir.
	store2, err := NewFileProposalStore(storeDir)
	if err != nil {
		t.Fatalf("reopen NewFileProposalStore() error = %v", err)
	}
	eng2 := NewEngineWithOptions(nil, EngineOptions{Store: store2})
	defer eng2.Close()

	afterRestart, ok := eng2.GetProposal(opened.ID)
	if !ok || afterRestart.NotifiedAt == nil {
		t.Fatalf("NotifiedAt did not survive store restart: %+v", afterRestart)
	}
	if !eng2.AlreadyNotifiedForIssueOrPR(afterRestart) {
		t.Fatal("AlreadyNotifiedForIssueOrPR must remain true after restart")
	}
	// Any synthetic second proposal sharing PRURL, PRBranch, or (ControllerKey, Category) is also suppressed.
	if !eng2.AlreadyNotifiedForIssueOrPR(&Proposal{ID: "new-1", PRURL: "https://github.com/org/myk3s/pull/1"}) {
		t.Fatal("expected AlreadyNotifiedForIssueOrPR true for matching PRURL")
	}
	if !eng2.AlreadyNotifiedForIssueOrPR(&Proposal{ID: "new-2", PRBranch: "sre-fix/podlogerror-falco-falco-a1b2c3d4"}) {
		t.Fatal("expected AlreadyNotifiedForIssueOrPR true for matching PRBranch")
	}
	if !eng2.AlreadyNotifiedForIssueOrPR(&Proposal{ID: "new-3", ControllerKey: "falco/DaemonSet/falco", Category: string(scanner.CategoryPodLogError)}) {
		t.Fatal("expected AlreadyNotifiedForIssueOrPR true for matching open-PR (ControllerKey, Category)")
	}

	// Legacy pre-upgrade PR persisted with PRURL != "" and NotifiedAt == nil still prevents duplicate notifications.
	diagLegacy := *diag
	diagLegacy.IssueID = "legacy-kured"
	legacyProp, err := eng2.CreateProposalForActor(&scanner.Issue{
		ID:        "legacy-kured",
		Namespace: "kured",
		Kind:      "Pod",
		Name:      "kured-sq4px",
		Parent:    &scanner.ResourceRef{Namespace: "kured", Kind: "DaemonSet", Name: "kured"},
		Category:  scanner.CategoryPodLogError,
	}, &diagLegacy, "sre-auto-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(legacy) error = %v", err)
	}
	if _, err := eng2.RecordPROpened(legacyProp.ID, "sre-auto-pr", "myk3s", "sre-fix/podlogerror-kured-kured-sq4px-4708d4fb", "https://github.com/org/myk3s/pull/2", 2, true, "Opened draft PR #2"); err != nil {
		t.Fatalf("RecordPROpened(legacy) error = %v", err)
	}
	if !eng2.AlreadyNotifiedForIssueOrPR(&Proposal{ID: "another-id", PRURL: "https://github.com/org/myk3s/pull/2"}) {
		t.Fatal("legacy persisted PR without NotifiedAt must suppress duplicate notifications for another proposal targeting the same PR")
	}
}
