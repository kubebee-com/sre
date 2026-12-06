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
	prCalls      int
	closeCalls   int
	lastClosedPR int
}

func (f *fakePRRunner) Config() agentharness.Config { return f.cfg }

func (f *fakePRRunner) CreateSolution(ctx context.Context, issue *scanner.Issue, harness agentharness.HarnessKind) (*agentharness.Solution, error) {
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
