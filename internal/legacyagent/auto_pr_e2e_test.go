package legacyagent

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

type fakePRRunner struct {
	mu           sync.Mutex
	cfg          agentharness.Config
	sol          *agentharness.Solution
	prRes        *agentharness.PRResult
	solveCalls   int
	prCalls      int
	closeCalls   int
	lastClosedPR int
}

func (f *fakePRRunner) Config() agentharness.Config { return f.cfg }

func (f *fakePRRunner) CreateSolution(ctx context.Context, issue *scanner.Issue, harness agentharness.HarnessKind) (*agentharness.Solution, error) {
	f.mu.Lock()
	f.solveCalls++
	f.mu.Unlock()
	return f.sol, nil
}

func (f *fakePRRunner) ApplySolution(ctx context.Context, req agentharness.ApplyRequest) (string, error) {
	return "applied", nil
}

func (f *fakePRRunner) CreateAndOpenPR(ctx context.Context, req agentharness.PRRequest) (*agentharness.PRResult, error) {
	f.mu.Lock()
	f.prCalls++
	f.mu.Unlock()
	return f.prRes, nil
}

func (f *fakePRRunner) ClosePullRequest(ctx context.Context, repoKey string, prNumber int, comment string) error {
	f.mu.Lock()
	f.closeCalls++
	f.lastClosedPR = prNumber
	f.mu.Unlock()
	return nil
}

type capturePRNotifier struct {
	mu              sync.Mutex
	proposalCreated []*remediation.Proposal
	prOpened        []*remediation.Proposal
}

func (c *capturePRNotifier) NotifyProposalCreated(ctx context.Context, p *remediation.Proposal) error {
	c.mu.Lock()
	c.proposalCreated = append(c.proposalCreated, p)
	c.mu.Unlock()
	return nil
}

func (c *capturePRNotifier) NotifyPROpened(ctx context.Context, p *remediation.Proposal) error {
	c.mu.Lock()
	c.prOpened = append(c.prOpened, p)
	c.mu.Unlock()
	return nil
}

func TestAutoInvestigatorOpensDraftPRAndNotifiesWithLink(t *testing.T) {
	eng := remediation.NewEngine(nil)
	defer eng.Close()

	cfg := &config.Config{
		AgentSolverEnabled:             true,
		AgentSolverAutoInvestigate:     true,
		AgentSolverAutoMinOccurrences:  1,
		AgentSolverAutoMinAge:          0,
		AgentSolverAutoMaxConcurrent:   2,
		AgentSolverAutoCooldown:        time.Minute,
		AgentSolverAutoPREnabled:       true,
		AgentSolverAutoPRDraft:         true,
		AgentSolverAutoPRMinConfidence: 0.75,
		AgentSolverAutoPRCloseResolved: true,
	}

	runner := &fakePRRunner{
		cfg: agentharness.Config{Enabled: true, Timeout: 30 * time.Second},
		sol: &agentharness.Solution{
			Harness:          agentharness.HarnessCodex,
			SandboxRuntime:   "gvisor",
			Summary:          "Disable single-replica PDB for ohc-pg-primary",
			RootCause:        "Single-replica PDB blocks Kured drain",
			RemediationPlan:  "Set pdb.enabled: false in apps/ohc/values.yaml",
			ActionType:       triage.ActionGitOpsPR,
			GitOpsPatch:      "--- a/apps/ohc/values.yaml\n+++ b/apps/ohc/values.yaml",
			TargetRepo:       "myk3s",
			VerificationPlan: "helm template apps/ohc",
			ConfidenceScore:  0.92,
		},
		prRes: &agentharness.PRResult{
			RepoKey:  "myk3s",
			Branch:   "sre-fix/pdb-ohc-1234",
			PRURL:    "https://github.com/org/myk3s/pull/99",
			PRNumber: 99,
			Draft:    true,
			Summary:  "Opened draft PR #99",
		},
	}

	notif := &capturePRNotifier{}
	autoInv := NewAutoInvestigator(context.Background(), cfg, runner, eng, nil, notif)

	issue := &scanner.Issue{
		ID:        "pdb-ohc-99",
		Namespace: "ohc",
		Kind:      "PodDisruptionBudget",
		Name:      "ohc-pg-primary",
		Severity:  scanner.SeverityMedium,
		Category:  scanner.CategoryPDBDisruptionsBlocked,
		Summary:   "Single-replica PDB blocks drain",
	}

	if !autoInv.ConsiderIssueImmediate(issue) {
		t.Fatal("expected ConsiderIssueImmediate to launch investigation")
	}
	if err := autoInv.Wait(context.Background()); err != nil {
		t.Fatalf("Wait() error = %v", err)
	}

	if runner.prCalls != 1 {
		t.Fatalf("expected 1 CreateAndOpenPR call, got %d", runner.prCalls)
	}
	if len(notif.prOpened) != 1 || notif.prOpened[0].PRURL != "https://github.com/org/myk3s/pull/99" {
		t.Fatalf("expected 1 PR opened notification with PR URL, got %+v", notif.prOpened)
	}
	if len(notif.proposalCreated) != 0 {
		t.Fatalf("expected 0 pending-approval notifications when Auto-PR succeeds, got %d", len(notif.proposalCreated))
	}

	// Explicit Alertmanager resolution closes the open PR cleanly
	closeResolvedAlertProposals(context.Background(), cfg, eng, runner, []string{issue.ID})
	if runner.closeCalls != 1 || runner.lastClosedPR != 99 {
		t.Fatalf("expected PR #99 to be closed on alert resolution, calls=%d last=%d", runner.closeCalls, runner.lastClosedPR)
	}
}

func TestAutoInvestigatorDoesNotAutoPRLiveClusterMutations(t *testing.T) {
	eng := remediation.NewEngine(nil)
	defer eng.Close()

	cfg := &config.Config{
		AgentSolverEnabled:             true,
		AgentSolverAutoInvestigate:     true,
		AgentSolverAutoMinOccurrences:  1,
		AgentSolverAutoMinAge:          0,
		AgentSolverAutoMaxConcurrent:   2,
		AgentSolverAutoPREnabled:       true,
		AgentSolverAutoPRDraft:         true,
		AgentSolverAutoPRMinConfidence: 0.75,
	}

	runner := &fakePRRunner{
		cfg: agentharness.Config{Enabled: true, Timeout: 30 * time.Second},
		sol: &agentharness.Solution{
			Harness:          agentharness.HarnessCodex,
			SandboxRuntime:   "gvisor",
			Summary:          "Restart wedged pod",
			RootCause:        "Deadlocked container",
			RemediationPlan:  "kubectl delete pod",
			ActionType:       triage.ActionAgentRemediation,
			ProposedCommands: []string{"kubectl delete pod -n apps api-1"},
			ConfidenceScore:  0.95,
		},
	}
	notif := &capturePRNotifier{}
	autoInv := NewAutoInvestigator(context.Background(), cfg, runner, eng, nil, notif)

	issue := &scanner.Issue{
		ID:        "pod-crash-1",
		Namespace: "apps",
		Kind:      "Pod",
		Name:      "api-1",
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryCrashLoop,
		Summary:   "Pod crashing",
	}
	if !autoInv.ConsiderIssueImmediate(issue) {
		t.Fatal("expected ConsiderIssueImmediate to launch")
	}
	_ = autoInv.Wait(context.Background())

	if runner.prCalls != 0 {
		t.Fatalf("live mutation ActionAgentRemediation MUST NOT invoke Auto-PR, got %d calls", runner.prCalls)
	}
	if len(notif.proposalCreated) != 1 || notif.proposalCreated[0].Status != remediation.StatusPending {
		t.Fatalf("expected pending approval notification for live mutation, got %+v", notif.proposalCreated)
	}
}

type fakePRCheckerRunner struct {
	*fakePRRunner
	lookupRes   *agentharness.PRLookupResult
	lookupCalls int
}

func (f *fakePRCheckerRunner) CheckExistingPR(ctx context.Context, repoKey, branch, branchStem string) (*agentharness.PRLookupResult, error) {
	f.mu.Lock()
	f.lookupCalls++
	res := f.lookupRes
	f.mu.Unlock()
	if res == nil {
		return &agentharness.PRLookupResult{}, nil
	}
	return res, nil
}

func TestAutoInvestigatorSkipsWhenGitHubAlreadyHasOpenPR(t *testing.T) {
	eng := remediation.NewEngine(nil)
	defer eng.Close()

	cfg := &config.Config{
		AgentSolverEnabled:             true,
		AgentSolverAutoInvestigate:     true,
		AgentSolverAutoMinOccurrences:  1,
		AgentSolverAutoMinAge:          0,
		AgentSolverAutoMaxConcurrent:   2,
		AgentSolverAutoCooldown:        time.Minute,
		AgentSolverAutoPREnabled:       true,
		AgentSolverAutoPRDraft:         true,
		AgentSolverAutoPRMinConfidence: 0.75,
	}

	baseRunner := &fakePRRunner{
		cfg: agentharness.Config{
			Enabled: true,
			Timeout: 30 * time.Second,
			Repos: []agentharness.GitRepoConfig{
				{Key: "myk3s", URL: "https://github.com/org/myk3s.git", BranchPrefix: "sre-fix/", Default: true},
			},
		},
		sol: &agentharness.Solution{
			Harness:         agentharness.HarnessCodex,
			ActionType:      triage.ActionGitOpsPR,
			GitOpsPatch:     "--- a/apps/falco/values.yaml\n+++ b/apps/falco/values.yaml",
			ConfidenceScore: 0.9,
		},
		prRes: &agentharness.PRResult{
			RepoKey:  "myk3s",
			Branch:   "sre-fix/podlogerror-falco-falco-a1b2c3d4",
			PRURL:    "https://github.com/org/myk3s/pull/999",
			PRNumber: 999,
			Draft:    true,
		},
	}
	runner := &fakePRCheckerRunner{
		fakePRRunner: baseRunner,
		lookupRes: &agentharness.PRLookupResult{
			Found:    true,
			State:    "open",
			PRURL:    "https://github.com/org/myk3s/pull/1",
			PRNumber: 1,
			Branch:   "sre-fix/podlogerror-falco-falco-4q2fp-7875135f",
			Draft:    true,
		},
	}
	notif := &capturePRNotifier{}
	autoInv := NewAutoInvestigator(context.Background(), cfg, runner, eng, nil, notif)

	issue := &scanner.Issue{
		ID:        "falco-log-new-pod",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-9x2ab",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryPodLogError,
		Summary:   "Different log line on restarted pod",
	}

	if !autoInv.ConsiderIssueImmediate(issue) {
		t.Fatal("expected ConsiderIssueImmediate to schedule worker")
	}
	if err := autoInv.Wait(context.Background()); err != nil {
		t.Fatalf("Wait() error = %v", err)
	}
	if runner.lookupCalls != 1 {
		t.Fatalf("expected 1 pre-flight CheckExistingPR call, got %d", runner.lookupCalls)
	}
	if baseRunner.solveCalls != 0 {
		t.Fatalf("expected 0 CreateSolution calls when open PR already exists on GitHub, got %d", baseRunner.solveCalls)
	}
	if baseRunner.prCalls != 0 {
		t.Fatalf("expected 0 CreateAndOpenPR calls when open PR already exists on GitHub, got %d", baseRunner.prCalls)
	}
	if len(notif.prOpened) != 0 || len(notif.proposalCreated) != 0 {
		t.Fatalf("expected 0 notifications when open PR already exists on GitHub, got pr=%d proposal=%d", len(notif.prOpened), len(notif.proposalCreated))
	}
}

func TestAutoInvestigatorNotifiesStrictlyOnceAcrossPodRestartsAndAgentRestart(t *testing.T) {
	storeDir := t.TempDir()
	store, err := remediation.NewFileProposalStore(storeDir)
	if err != nil {
		t.Fatalf("NewFileProposalStore() error = %v", err)
	}
	eng := remediation.NewEngineWithOptions(nil, remediation.EngineOptions{Store: store})
	defer eng.Close()

	cfg := &config.Config{
		AgentSolverEnabled:             true,
		AgentSolverAutoInvestigate:     true,
		AgentSolverAutoMinOccurrences:  1,
		AgentSolverAutoMinAge:          0,
		AgentSolverAutoMaxConcurrent:   2,
		AgentSolverAutoCooldown:        time.Minute,
		AgentSolverAutoPREnabled:       true,
		AgentSolverAutoPRDraft:         true,
		AgentSolverAutoPRMinConfidence: 0.75,
	}

	runner := &fakePRRunner{
		cfg: agentharness.Config{
			Enabled: true,
			Timeout: 30 * time.Second,
			Repos: []agentharness.GitRepoConfig{
				{Key: "myk3s", URL: "https://github.com/org/myk3s.git", BranchPrefix: "sre-fix/", Default: true},
			},
		},
		sol: &agentharness.Solution{
			Harness:         agentharness.HarnessCodex,
			Summary:         "Fix Falco rule noise",
			RootCause:       "Expected CSI resizer notice",
			RemediationPlan: "Update apps/falco/values.yaml",
			ActionType:      triage.ActionGitOpsPR,
			GitOpsPatch:     "--- a/apps/falco/values.yaml\n+++ b/apps/falco/values.yaml",
			TargetRepo:      "myk3s",
			ConfidenceScore: 0.91,
		},
		prRes: &agentharness.PRResult{
			RepoKey:  "myk3s",
			Branch:   "sre-fix/podlogerror-falco-falco-a1b2c3d4",
			PRURL:    "https://github.com/org/myk3s/pull/42",
			PRNumber: 42,
			Draft:    true,
			Reused:   false,
			Summary:  "Opened draft PR #42",
		},
	}

	notif := &capturePRNotifier{}
	autoInv1 := NewAutoInvestigator(context.Background(), cfg, runner, eng, nil, notif)

	podA := &scanner.Issue{
		ID:        "falco-a",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-4q2fp",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryPodLogError,
		Summary:   "First error snippet",
	}
	if !autoInv1.ConsiderIssueImmediate(podA) {
		t.Fatal("expected first DaemonSet pod to trigger investigation")
	}
	_ = autoInv1.Wait(context.Background())

	if runner.prCalls != 1 || len(notif.prOpened) != 1 {
		t.Fatalf("expected 1 PR and 1 notification for first issue, got prCalls=%d notifications=%d", runner.prCalls, len(notif.prOpened))
	}

	// Simulate sre-agent restart (brand-new AutoInvestigator with empty in-memory maps,
	// backed by the same durable Engine) receiving an error from a sibling DaemonSet pod.
	autoInv2 := NewAutoInvestigator(context.Background(), cfg, runner, eng, nil, notif)
	podB := &scanner.Issue{
		ID:        "falco-b",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-9x2ab",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Severity:  scanner.SeverityHigh,
		Category:  scanner.CategoryPodLogError,
		Summary:   "Different error snippet after pod restart",
	}
	if autoInv2.ConsiderIssue(podB, nil, nil, nil) {
		t.Fatal("expected restarted AutoInvestigator to skip sibling DaemonSet pod covered by open PR")
	}
	_ = autoInv2.ConsiderIssueImmediate(podB)
	_ = autoInv2.Wait(context.Background())

	if runner.prCalls != 1 {
		t.Fatalf("expected still 1 PR call after sibling pod & restart, got %d", runner.prCalls)
	}
	if len(notif.prOpened) != 1 || len(notif.proposalCreated) != 0 {
		t.Fatalf("expected strictly 1 total notification, got prOpened=%d proposalCreated=%d", len(notif.prOpened), len(notif.proposalCreated))
	}

	// Even with a completely empty Engine (e.g. PVC wiped), if CreateAndOpenPR returns Reused=true,
	// zero notifications may be dispatched.
	freshEng := remediation.NewEngine(nil)
	defer freshEng.Close()
	reusedRunner := &fakePRRunner{
		cfg: runner.cfg,
		sol: runner.sol,
		prRes: &agentharness.PRResult{
			RepoKey:  "myk3s",
			Branch:   "sre-fix/podlogerror-falco-falco-a1b2c3d4",
			PRURL:    "https://github.com/org/myk3s/pull/42",
			PRNumber: 42,
			Draft:    true,
			Reused:   true,
			Summary:  "Updated existing draft PR #42",
		},
	}
	freshNotif := &capturePRNotifier{}
	autoInv3 := NewAutoInvestigator(context.Background(), cfg, reusedRunner, freshEng, nil, freshNotif)
	if !autoInv3.ConsiderIssueImmediate(podB) {
		t.Fatal("expected fresh engine to schedule investigation")
	}
	_ = autoInv3.Wait(context.Background())
	if len(freshNotif.prOpened) != 0 || len(freshNotif.proposalCreated) != 0 {
		t.Fatalf("Reused=true PR MUST send 0 notifications, got prOpened=%d proposalCreated=%d", len(freshNotif.prOpened), len(freshNotif.proposalCreated))
	}
}

func TestReconcileResolvedPRsProtectsIntermittentAndRecentPRs(t *testing.T) {
	eng := remediation.NewEngine(nil)
	defer eng.Close()

	cfg := &config.Config{
		AgentSolverAutoPREnabled:       true,
		AgentSolverAutoPRCloseResolved: true,
	}
	runner := &fakePRRunner{cfg: agentharness.Config{Enabled: true}}
	autoInv := NewAutoInvestigator(context.Background(), cfg, runner, eng, nil, nil)

	// 1. Intermittent category (PodLogError) PR must NEVER be auto-closed by scan reconciliation.
	logIssue := &scanner.Issue{
		ID:        "log-1",
		Namespace: "falco",
		Kind:      "Pod",
		Name:      "falco-4q2fp",
		Parent:    &scanner.ResourceRef{Namespace: "falco", Kind: "DaemonSet", Name: "falco"},
		Category:  scanner.CategoryPodLogError,
	}
	diag := &triage.Diagnosis{
		IssueID:         logIssue.ID,
		Summary:         "Tune Falco rule",
		RootCause:       "Expected CSI resizer notice",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Update apps/falco/values.yaml",
		ActionType:      triage.ActionGitOpsPR,
		ProposedCommand: "# open GitOps PR via sre-gitops-pr",
		GitOpsPatch:     "diff",
		ConfidenceScore: 0.9,
		AgentHarness:    "codex",
	}
	pLog, err := eng.CreateProposalForActor(logIssue, diag, "sre-auto-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(log) error = %v", err)
	}
	if _, err := eng.RecordPROpened(pLog.ID, "sre-auto-pr", "myk3s", "sre-fix/podlogerror-falco-falco-a1b2c3d4", "https://github.com/org/myk3s/pull/1", 1, true, "PR #1"); err != nil {
		t.Fatalf("RecordPROpened(log) error = %v", err)
	}

	// 2. Non-intermittent category (PDBDisruptionsBlocked) opened just now (< 24h) must also stay open.
	pdbIssue := &scanner.Issue{
		ID:        "pdb-1",
		Namespace: "ohc",
		Kind:      "PodDisruptionBudget",
		Name:      "ohc-pg",
		Category:  scanner.CategoryPDBDisruptionsBlocked,
	}
	diagPDB := *diag
	diagPDB.IssueID = pdbIssue.ID
	pPDB, err := eng.CreateProposalForActor(pdbIssue, &diagPDB, "sre-auto-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(pdb) error = %v", err)
	}
	if _, err := eng.RecordPROpened(pPDB.ID, "sre-auto-pr", "myk3s", "sre-fix/pdb-ohc-ohc-pg-12345678", "https://github.com/org/myk3s/pull/2", 2, true, "PR #2"); err != nil {
		t.Fatalf("RecordPROpened(pdb) error = %v", err)
	}

	// Reconcile against an empty activeIssues list: neither PR should be prematurely closed!
	reconcileResolvedProposalsAndPRs(context.Background(), cfg, eng, autoInv, nil)
	if runner.closeCalls != 0 {
		t.Fatalf("expected 0 premature PR closes for intermittent/recent PRs, got %d", runner.closeCalls)
	}
	if len(eng.ListOpenAutoPRs()) != 2 {
		t.Fatalf("expected both open PRs to remain tracked, got %d", len(eng.ListOpenAutoPRs()))
	}
}
