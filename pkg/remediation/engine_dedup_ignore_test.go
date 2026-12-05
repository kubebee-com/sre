package remediation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	"k8s.io/client-go/kubernetes/fake"
)

func testInvestigatedDiagnosis(issueID string, action triage.ActionType) *triage.Diagnosis {
	return &triage.Diagnosis{
		IssueID:         issueID,
		Summary:         "Container repeatedly crashes due to missing env var",
		RootCause:       "Deployment spec omits DATABASE_URL secret reference",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Add DATABASE_URL envFrom and rollout restart",
		ActionType:      action,
		ProposedCommand: "kubectl rollout restart deployment/payments -n prod",
		ConfidenceScore: 0.92,
		ProviderName:    "openai",
		AgentHarness:    "codex",
	}
}

func TestEngineControllerDeduplicationAndCascadeSuppression(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileProposalStore(dir)
	if err != nil {
		t.Fatalf("NewFileProposalStore() error = %v", err)
	}
	engine := NewEngineWithStore(fake.NewSimpleClientset(), store)
	defer engine.Close()

	pod1 := &scanner.Issue{
		ID:                    "issue-pod-rs1-a",
		Namespace:             "prod",
		Kind:                  "Pod",
		Name:                  "payments-7d9c8f7b5f-abc12",
		Category:              scanner.CategoryCrashLoop,
		Summary:               "Container 'api' in pod payments-7d9c8f7b5f-abc12 is in CrashLoopBackOff",
		TargetUID:             "uid-pod-1",
		TargetResourceVersion: "11",
		Parent:                &scanner.ResourceRef{Namespace: "prod", Kind: "ReplicaSet", Name: "payments-7d9c8f7b5f"},
	}
	first, err := engine.CreateProposalForActor(pod1, testInvestigatedDiagnosis(pod1.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(pod1) error = %v", err)
	}
	if first.ControllerKey != "prod/Deployment/payments" || first.Signature == "" || !first.InvestigationComplete || first.SolutionRevision != 1 {
		t.Fatalf("unexpected proposal metadata: %#v", first)
	}

	// Replaced pod under a new ReplicaSet rollout hash deduplicates to the active proposal.
	pod2 := &scanner.Issue{
		ID:                    "issue-pod-rs2-b",
		Namespace:             "prod",
		Kind:                  "Pod",
		Name:                  "payments-6b5d4c3b2a-xyz89",
		Category:              scanner.CategoryCrashLoop,
		Summary:               "Container 'api' in pod payments-6b5d4c3b2a-xyz89 is in CrashLoopBackOff",
		TargetUID:             "uid-pod-2",
		TargetResourceVersion: "12",
		Parent:                &scanner.ResourceRef{Namespace: "prod", Kind: "ReplicaSet", Name: "payments-6b5d4c3b2a"},
	}
	dup, err := engine.CreateProposalForActor(pod2, testInvestigatedDiagnosis(pod2.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(pod2) error = %v", err)
	}
	if dup.ID != first.ID {
		t.Fatalf("expected controller dedup to reuse %q, got %q", first.ID, dup.ID)
	}

	// Subordinate WarningEvent for the same Deployment controller deduplicates too.
	warn := &scanner.Issue{
		ID:        "issue-warn-pod-1",
		Namespace: "prod",
		Kind:      "Pod",
		Name:      "payments-7d9c8f7b5f-abc12",
		Category:  scanner.CategoryWarningEvent,
		Summary:   "Warning event BackOff for Pod payments-7d9c8f7b5f-abc12",
		Details:   "[BackOff] Back-off restarting failed container",
	}
	warnDup, err := engine.CreateProposalForActor(warn, testInvestigatedDiagnosis(warn.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(warn) error = %v", err)
	}
	if warnDup.ID != first.ID {
		t.Fatalf("expected controller warning event to reuse %q, got %q", first.ID, warnDup.ID)
	}

	// Distinct failure category on the same Deployment creates its own proposal.
	imgIssue := &scanner.Issue{
		ID:        "issue-image-pull",
		Namespace: "prod",
		Kind:      "Pod",
		Name:      "payments-6b5d4c3b2a-xyz89",
		Category:  scanner.CategoryImagePull,
		Summary:   "Failed to pull image 'ghcr.io/kubebee/pay:bad' for container 'api'",
		Parent:    &scanner.ResourceRef{Namespace: "prod", Kind: "ReplicaSet", Name: "payments-6b5d4c3b2a"},
	}
	other, err := engine.CreateProposalForActor(imgIssue, testInvestigatedDiagnosis(imgIssue.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(imgIssue) error = %v", err)
	}
	if other.ID == first.ID {
		t.Fatal("distinct category on same controller should not collide with CrashLoop proposal")
	}

	// DeploymentMismatch <-> ReplicaSetStuck cascade on the same controller deduplicates.
	deployIssue := &scanner.Issue{
		ID:        "issue-deploy-mismatch",
		Namespace: "prod",
		Kind:      "Deployment",
		Name:      "api",
		Category:  scanner.CategoryDeploymentMismatch,
		Summary:   "Deployment has 0/2 ready replicas",
	}
	deployProp, err := engine.CreateProposalForActor(deployIssue, testInvestigatedDiagnosis(deployIssue.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(deploy) error = %v", err)
	}
	rsIssue := &scanner.Issue{
		ID:        "issue-rs-stuck",
		Namespace: "prod",
		Kind:      "ReplicaSet",
		Name:      "api-7d9c8f7b5f",
		Category:  scanner.CategoryReplicaSetStuck,
		Summary:   "ReplicaSet is not ready: ReadyReplicasMismatch",
		Parent:    &scanner.ResourceRef{Namespace: "prod", Kind: "Deployment", Name: "api"},
	}
	rsProp, err := engine.CreateProposalForActor(rsIssue, testInvestigatedDiagnosis(rsIssue.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(rs) error = %v", err)
	}
	if rsProp.ID != deployProp.ID {
		t.Fatalf("expected DeploymentMismatch + ReplicaSetStuck to deduplicate (%q vs %q)", deployProp.ID, rsProp.ID)
	}
}

func TestEngineInvestigationCompleteGateDistinguishesRuleTriageFromAI(t *testing.T) {
	engine := NewEngine(fake.NewSimpleClientset())
	defer engine.Close()

	ruleDiag := &triage.Diagnosis{
		IssueID:         "rule-issue",
		Summary:         "Pod crashed",
		RootCause:       "Fallback heuristic",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Inspect logs",
		ActionType:      triage.ActionManual,
		ProposedCommand: "kubectl logs pod-a -n default",
		ConfidenceScore: 0.4,
		ProviderName:    triage.RuleBasedProviderName,
	}
	pRule, err := engine.CreateProposalForActor(&scanner.Issue{ID: "rule-issue", Namespace: "default", Kind: "Pod", Name: "pod-a"}, ruleDiag, "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(rule) error = %v", err)
	}
	if pRule.InvestigationComplete {
		t.Fatal("RuleBasedProviderName proposal must have InvestigationComplete=false")
	}

	aiProp, err := engine.CreateProposalForActor(&scanner.Issue{ID: "ai-issue", Namespace: "default", Kind: "Pod", Name: "pod-b"}, testInvestigatedDiagnosis("ai-issue", triage.ActionAgentRemediation), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(ai) error = %v", err)
	}
	if !aiProp.InvestigationComplete {
		t.Fatal("AgentHarness proposal must have InvestigationComplete=true")
	}
}

func TestEnginePersistentIgnoreLedgerAcrossRestartsAndTTL(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileProposalStore(dir)
	if err != nil {
		t.Fatalf("NewFileProposalStore() error = %v", err)
	}
	engine := NewEngineWithStore(fake.NewSimpleClientset(), store)

	pod1 := &scanner.Issue{
		ID:        "sup-pod-1",
		Namespace: "apps",
		Kind:      "Pod",
		Name:      "worker-7d9c8f7b5f-11111",
		Category:  scanner.CategoryCrashLoop,
		Summary:   "Container 'worker' in pod worker-7d9c8f7b5f-11111 is in CrashLoopBackOff",
		Parent:    &scanner.ResourceRef{Namespace: "apps", Kind: "ReplicaSet", Name: "worker-7d9c8f7b5f"},
	}
	created, err := engine.CreateProposalForActor(pod1, testInvestigatedDiagnosis(pod1.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor() error = %v", err)
	}

	ignored, err := engine.Ignore(created.ID, "alice@kubeb.com", "expected crash during migration", 0)
	if err != nil {
		t.Fatalf("Ignore() error = %v", err)
	}
	if ignored.Status != StatusIgnored || ignored.SuppressionRuleID == "" || ignored.IgnoredBy != "alice@kubeb.com" {
		t.Fatalf("unexpected ignored proposal: %#v", ignored)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("engine.Close() error = %v", err)
	}

	// Re-open FileProposalStore and verify suppression ledger survived restart.
	reopenedStore, err := NewFileProposalStore(dir)
	if err != nil {
		t.Fatalf("reopen FileProposalStore error = %v", err)
	}
	reopenedEngine := NewEngineWithStore(fake.NewSimpleClientset(), reopenedStore)
	defer reopenedEngine.Close()

	rules, err := reopenedEngine.ListSuppressions()
	if err != nil || len(rules) != 1 || rules[0].ID != ignored.SuppressionRuleID {
		t.Fatalf("ListSuppressions() after restart = %#v, err = %v", rules, err)
	}

	// A new pod under the same controller & signature must remain suppressed.
	pod2 := &scanner.Issue{
		ID:        "sup-pod-2",
		Namespace: "apps",
		Kind:      "Pod",
		Name:      "worker-6b5d4c3b2a-22222",
		Category:  scanner.CategoryCrashLoop,
		Summary:   "Container 'worker' in pod worker-6b5d4c3b2a-22222 is in CrashLoopBackOff",
		Parent:    &scanner.ResourceRef{Namespace: "apps", Kind: "ReplicaSet", Name: "worker-6b5d4c3b2a"},
	}
	if !reopenedEngine.IsIssueSuppressed(pod2) {
		t.Fatal("expected replacement pod under ignored controller/signature to be suppressed")
	}
	if _, err := reopenedEngine.CreateProposalForActor(pod2, testInvestigatedDiagnosis(pod2.ID, triage.ActionManual), "scanner"); !errors.Is(err, ErrProposalSuppressed) {
		t.Fatalf("CreateProposalForActor(suppressed) err = %v, want ErrProposalSuppressed", err)
	}

	// Deleting the suppression lifts it cleanly and records an audit event.
	if err := reopenedEngine.DeleteSuppression(ignored.SuppressionRuleID, "alice@kubeb.com"); err != nil {
		t.Fatalf("DeleteSuppression() error = %v", err)
	}
	if reopenedEngine.IsIssueSuppressed(pod2) {
		t.Fatal("expected pod2 to no longer be suppressed after DeleteSuppression")
	}
	resumed, err := reopenedEngine.CreateProposalForActor(pod2, testInvestigatedDiagnosis(pod2.ID, triage.ActionManual), "scanner")
	if err != nil || resumed == nil {
		t.Fatalf("CreateProposalForActor after DeleteSuppression = %#v, err = %v", resumed, err)
	}

	// Verify expired TTL rule does not suppress.
	past := time.Now().UTC().Add(-time.Minute)
	if _, err := reopenedEngine.AddSuppression(SuppressionRule{
		ID:            "sup-ttl-expired",
		ControllerKey: "apps/Deployment/expired-app",
		CreatedBy:     "alice@kubeb.com",
		ExpiresAt:     &past,
	}); err != nil {
		t.Fatalf("AddSuppression(expired) error = %v", err)
	}
	if reopenedEngine.IsIssueSuppressed(&scanner.Issue{Namespace: "apps", Kind: "Deployment", Name: "expired-app", Category: scanner.CategoryCrashLoop}) {
		t.Fatal("expired TTL suppression must not match")
	}
}

func TestEngineSuggestReviseAndPostApplyVerificationLifecycle(t *testing.T) {
	verifier := staticVerifier{result: VerificationResult{Status: VerificationStatusVerified}}
	observer := &recordingOutcomeObserver{}
	engine := NewEngineWithVerificationOptions(fake.NewSimpleClientset(), EngineOptions{
		Executor:         staticExecutor{result: "gitops pr opened"},
		ExecutionTimeout: time.Second,
	}, EngineVerificationOptions{
		Verifier:        verifier,
		OutcomeObserver: observer,
	})
	defer engine.Close()

	issue := &scanner.Issue{
		ID:                    "suggest-issue-1",
		Namespace:             "prod",
		Kind:                  "Deployment",
		Name:                  "checkout",
		Category:              scanner.CategoryDeploymentMismatch,
		Summary:               "Deployment checkout has 0/2 ready replicas",
		TargetUID:             "uid-deploy-1",
		TargetResourceVersion: "21",
	}
	firstDiag := testInvestigatedDiagnosis(issue.ID, triage.ActionManual)
	p1, err := engine.CreateProposalForActor(issue, firstDiag, "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor() error = %v", err)
	}

	suggested, err := engine.SuggestAction(p1.ID, "alice@kubeb.com", "Open a GitOps PR bumping image tag instead of manual restart")
	if err != nil {
		t.Fatalf("SuggestAction() error = %v", err)
	}
	if suggested.Status != StatusSuggested || suggested.InvestigationComplete || suggested.UserGuidance == "" {
		t.Fatalf("unexpected suggested state: %#v", suggested)
	}

	// While StatusSuggested, rescans must NOT spawn a duplicate proposal.
	dupWhileSuggested, err := engine.CreateProposalForActor(issue, firstDiag, "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor during StatusSuggested error = %v", err)
	}
	if dupWhileSuggested.ID != p1.ID {
		t.Fatalf("scan created duplicate %q while %q was SUGGESTED", dupWhileSuggested.ID, p1.ID)
	}

	// AI re-investigation finishes and revises proposal to ActionGitOpsPR with GitOpsPatch.
	revisedDiag := testInvestigatedDiagnosis(issue.ID, triage.ActionGitOpsPR)
	revisedDiag.GitOpsPatch = "--- a/deploy.yaml\n+++ b/deploy.yaml\n"
	revised, err := engine.ReviseProposal(p1.ID, "sre-sandbox-ai", revisedDiag, true)
	if err != nil {
		t.Fatalf("ReviseProposal() error = %v", err)
	}
	if revised.Status != StatusPending || revised.SolutionRevision != 2 || !revised.InvestigationComplete || len(revised.Revisions) != 1 {
		t.Fatalf("unexpected revised proposal: %#v", revised)
	}
	if revised.Revision <= suggested.Revision {
		t.Fatalf("store Revision did not advance: %d <= %d", revised.Revision, suggested.Revision)
	}

	// Approving the revised GitOpsPR (with AgentHarness/GitOpsPatch) runs executor AND verifier.
	if _, err := engine.Approve(context.Background(), revised.ID, "alice@kubeb.com"); err != nil {
		t.Fatalf("Approve() error = %v", err)
	}
	completed := waitForTerminalProposal(t, engine, revised.ID)
	if completed.Status != StatusCompleted || completed.VerificationStatus != VerificationStatusVerified {
		t.Fatalf("expected COMPLETED + VERIFIED for agent GitOpsPR, got status=%s verification=%s (%s)", completed.Status, completed.VerificationStatus, completed.VerificationError)
	}

	// Reject -> ReviseProposal -> Approve ActionAgentRemediation also executes and runs verifier.
	issue2 := &scanner.Issue{
		ID:                    "suggest-issue-2",
		Namespace:             "prod",
		Kind:                  "Deployment",
		Name:                  "billing",
		Category:              scanner.CategoryDeploymentMismatch,
		Summary:               "Deployment billing has 0/1 ready replicas",
		TargetUID:             "uid-deploy-2",
		TargetResourceVersion: "31",
	}
	p2, err := engine.CreateProposalForActor(issue2, testInvestigatedDiagnosis(issue2.ID, triage.ActionManual), "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(issue2) error = %v", err)
	}
	if _, err := engine.Reject(p2.ID, "alice@kubeb.com", "wrong action"); err != nil {
		t.Fatalf("Reject() error = %v", err)
	}
	agentDiag := testInvestigatedDiagnosis(issue2.ID, triage.ActionAgentRemediation)
	revised2, err := engine.ReviseProposal(p2.ID, "sre-sandbox-ai", agentDiag, true)
	if err != nil {
		t.Fatalf("ReviseProposal(from rejected) error = %v", err)
	}
	if revised2.Status != StatusPending || revised2.RejectedBy != "" || len(revised2.Revisions) != 1 || revised2.Revisions[0].RejectionReason != "wrong action" {
		t.Fatalf("unexpected revised2 state: %#v", revised2)
	}
	if _, err := engine.Approve(context.Background(), revised2.ID, "alice@kubeb.com"); err != nil {
		t.Fatalf("Approve(revised2) error = %v", err)
	}
	completed2 := waitForTerminalProposal(t, engine, revised2.ID)
	if completed2.Status != StatusCompleted || completed2.VerificationStatus != VerificationStatusVerified {
		t.Fatalf("expected COMPLETED + VERIFIED for ActionAgentRemediation, got status=%s verification=%s (%s)", completed2.Status, completed2.VerificationStatus, completed2.VerificationError)
	}
}
