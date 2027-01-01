package legacyagent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/notifier"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

type prOpenedNotifier interface {
	NotifyPROpened(ctx context.Context, p *remediation.Proposal) error
}

type multiProposalNotifier struct {
	webhook proposalCreationNotifier
	bark    *notifier.BarkNotifier
}

func (m multiProposalNotifier) NotifyProposalCreated(ctx context.Context, p *remediation.Proposal) error {
	var errs []error
	if m.webhook != nil {
		if err := m.webhook.NotifyProposalCreated(ctx, p); err != nil {
			errs = append(errs, err)
		}
	}
	if m.bark != nil && m.bark.HasBarkConfig() {
		if err := m.bark.NotifyProposalCreated(ctx, p); err != nil && !errors.Is(err, notifier.ErrProposalNotReadyForBark) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m multiProposalNotifier) NotifyPROpened(ctx context.Context, p *remediation.Proposal) error {
	var errs []error
	if m.webhook != nil {
		if err := m.webhook.NotifyProposalCreated(ctx, p); err != nil {
			errs = append(errs, err)
		}
	}
	if m.bark != nil && m.bark.HasBarkConfig() {
		if err := m.bark.NotifyPROpened(ctx, p); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type barkTerminalObserver struct {
	next remediation.OutcomeObserver
	bark *notifier.BarkNotifier
}

func (o barkTerminalObserver) ObserveOutcome(ctx context.Context, p *remediation.Proposal) error {
	var errs []error
	if o.next != nil {
		if err := o.next.ObserveOutcome(ctx, p); err != nil {
			errs = append(errs, err)
		}
	}
	if o.bark != nil && o.bark.HasBarkConfig() && p != nil {
		// Notify Bark on real execution completion or failure only; skip silent
		// stale/expired sweeps and Auto-PRs (which send a dedicated PR alert).
		if (p.Status == remediation.StatusCompleted && strings.TrimSpace(p.PRURL) == "") || p.Status == remediation.StatusFailed {
			if err := o.bark.NotifyExecutionResult(ctx, p); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

type observationWindow struct {
	firstSeen time.Time
	count     int
}

// AutoInvestigator orchestrates bounded automatic Phase 1 read-only AI
// investigation before notifying the operator, plus guided re-solve requests
// submitted via "Suggest different action".
type AutoInvestigator struct {
	baseCtx        context.Context
	cfg            *config.Config
	runner         agentharness.Runner
	eng            *remediation.Engine
	history        scanner.HistoryStore
	notif          proposalCreationNotifier
	sem            chan struct{}
	minOccurrences int
	minAge         time.Duration
	cooldown       time.Duration
	solveTimeout   time.Duration
	nowFn          func() time.Time

	mu          sync.Mutex
	known       map[string]bool
	inFlight    map[string]bool
	lastAttempt map[string]time.Time
	observed    map[string]*observationWindow
	wg          sync.WaitGroup
}

// NewAutoInvestigator constructs an AutoInvestigator when auto-solve is enabled.
func NewAutoInvestigator(
	ctx context.Context,
	cfg *config.Config,
	runner agentharness.Runner,
	eng *remediation.Engine,
	history scanner.HistoryStore,
	notif proposalCreationNotifier,
) *AutoInvestigator {
	if ctx == nil {
		ctx = context.Background()
	}
	maxConcurrent := config.DefaultAgentSolverAutoMaxConcurrent
	minOcc := config.DefaultAgentSolverAutoMinOccurrences
	minAge := time.Duration(0)
	cooldown := config.DefaultAgentSolverAutoCooldown
	solveTimeout := agentharness.DefaultTimeout

	if cfg != nil {
		if cfg.AgentSolverAutoMaxConcurrent > 0 {
			maxConcurrent = cfg.AgentSolverAutoMaxConcurrent
		}
		if cfg.AgentSolverAutoMinOccurrences > 0 {
			minOcc = cfg.AgentSolverAutoMinOccurrences
		}
		if cfg.AgentSolverAutoMinAge >= 0 {
			minAge = cfg.AgentSolverAutoMinAge
		}
		if cfg.AgentSolverAutoCooldown > 0 {
			cooldown = cfg.AgentSolverAutoCooldown
		}
		if cfg.AgentSolverTimeout > 0 {
			solveTimeout = cfg.AgentSolverTimeout
		}
	}
	if runner != nil && runner.Config().Timeout > 0 {
		solveTimeout = runner.Config().Timeout
	}

	return &AutoInvestigator{
		baseCtx:        ctx,
		cfg:            cfg,
		runner:         runner,
		eng:            eng,
		history:        history,
		notif:          notif,
		sem:            make(chan struct{}, maxConcurrent),
		minOccurrences: minOcc,
		minAge:         minAge,
		cooldown:       cooldown,
		solveTimeout:   solveTimeout,
		nowFn:          time.Now,
		known:          make(map[string]bool),
		inFlight:       make(map[string]bool),
		lastAttempt:    make(map[string]time.Time),
		observed:       make(map[string]*observationWindow),
	}
}

func (a *AutoInvestigator) Enabled() bool {
	return a != nil && a.cfg != nil && a.cfg.AgentSolverEnabled && a.cfg.AgentSolverAutoInvestigate && a.runner != nil && a.eng != nil
}

// ShouldManageIssue returns true when this issue should go through automatic
// Phase 1 AI sandbox investigation rather than creating an uninvestigated
// proposal directly during a scan.
func (a *AutoInvestigator) ShouldManageIssue(issue *scanner.Issue) bool {
	return a.Enabled() && isAutoInvestigateCandidate(a.cfg, issue) && !a.knownNoise(issue)
}

func isSolverSelfIssue(cfg *config.Config, issue *scanner.Issue) bool {
	if issue == nil {
		return false
	}
	solverNS := agentharness.DefaultSandboxNamespace
	if cfg != nil && strings.TrimSpace(cfg.AgentSolverNamespace) != "" {
		solverNS = strings.TrimSpace(cfg.AgentSolverNamespace)
	}
	if !strings.EqualFold(strings.TrimSpace(issue.Namespace), solverNS) {
		return false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(issue.Name)), "sre-solver-") {
		return true
	}
	return issue.Parent != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(issue.Parent.Name)), "sre-solver-")
}

func isAutoInvestigateCandidate(cfg *config.Config, issue *scanner.Issue) bool {
	if issue == nil || isSolverSelfIssue(cfg, issue) || isSelfAgentLogIssue(cfg, issue) {
		return false
	}
	switch issue.Severity {
	case scanner.SeverityCritical, scanner.SeverityHigh, scanner.SeverityMedium:
		return true
	default:
		return false
	}
}

func isSelfAgentLogIssue(cfg *config.Config, issue *scanner.Issue) bool {
	if issue == nil || issue.Category != scanner.CategoryPodLogError {
		return false
	}
	solverNS := agentharness.DefaultSandboxNamespace
	if cfg != nil && strings.TrimSpace(cfg.AgentSolverNamespace) != "" {
		solverNS = strings.TrimSpace(cfg.AgentSolverNamespace)
	}
	if !strings.EqualFold(strings.TrimSpace(issue.Namespace), solverNS) {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(issue.Name))
	if strings.HasPrefix(name, "sre-agent-") {
		return true
	}
	return issue.Parent != nil && strings.EqualFold(strings.TrimSpace(issue.Parent.Name), "sre-agent")
}

// ConsiderIssue evaluates an actionable finding from a scan: if suppressed or
// already covered by an active proposal, it skips silently; if persistent enough
// (min occurrences and age), it launches bounded Phase 1 AI investigation and
// notifies only once a concrete investigated plan is created.
func (a *AutoInvestigator) ConsiderIssue(
	issue *scanner.Issue,
	existingProposals []*remediation.Proposal,
	historyEntries []scanner.HistoryEntry,
	scanKnown map[string]bool,
) bool {
	if !a.ShouldManageIssue(issue) {
		return false
	}
	if a.eng.IsIssueSuppressed(issue) {
		return false
	}
	if hasCoveringActiveProposal(issue, existingProposals) || hasCoveringActiveProposal(issue, a.eng.ListProposals()) {
		return false
	}

	dedupKey := autoInvestigateDedupKey(issue)
	if dedupKey == "" {
		return false
	}

	now := a.nowFn()
	occ, age := a.recordAndMeasurePersistence(dedupKey, issue, historyEntries, now)
	if occ < a.minOccurrences || age < a.minAge {
		return false
	}

	a.mu.Lock()
	if a.inFlight[dedupKey] {
		a.mu.Unlock()
		return false
	}
	if last, seen := a.lastAttempt[dedupKey]; seen && a.cooldown > 0 && now.Sub(last) < a.cooldown {
		a.mu.Unlock()
		return false
	}
	if scanKnown != nil {
		for k, v := range scanKnown {
			if v {
				a.known[k] = true
			}
		}
	}
	a.inFlight[dedupKey] = true
	a.mu.Unlock()

	select {
	case a.sem <- struct{}{}:
	default:
		a.mu.Lock()
		delete(a.inFlight, dedupKey)
		a.mu.Unlock()
		return false
	}

	issueCopy := cloneScannerIssue(issue)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			<-a.sem
			a.mu.Lock()
			delete(a.inFlight, dedupKey)
			a.lastAttempt[dedupKey] = a.nowFn()
			a.mu.Unlock()
		}()
		a.executeAutoSolve(dedupKey, issueCopy)
	}()
	return true
}

// ConsiderIssueImmediate enqueues a qualifying webhook/alert issue without
// waiting for multi-scan persistence thresholds (Alertmanager already applied
// its PromQL `for:` hold window before firing). Deduplication, suppression,
// cooldown, and concurrency caps still apply.
func (a *AutoInvestigator) ConsiderIssueImmediate(issue *scanner.Issue) bool {
	if !a.ShouldManageIssue(issue) {
		return false
	}
	if a.eng.IsIssueSuppressed(issue) {
		return false
	}
	existingProposals := a.eng.ListProposals()
	if hasCoveringActiveProposal(issue, existingProposals) {
		return false
	}
	dedupKey := autoInvestigateDedupKey(issue)
	if dedupKey == "" {
		return false
	}
	now := a.nowFn()
	a.mu.Lock()
	if a.inFlight[dedupKey] {
		a.mu.Unlock()
		return false
	}
	if last, seen := a.lastAttempt[dedupKey]; seen && a.cooldown > 0 && now.Sub(last) < a.cooldown {
		a.mu.Unlock()
		return false
	}
	a.inFlight[dedupKey] = true
	a.mu.Unlock()

	select {
	case a.sem <- struct{}{}:
	default:
		a.mu.Lock()
		delete(a.inFlight, dedupKey)
		a.mu.Unlock()
		return false
	}

	issueCopy := cloneScannerIssue(issue)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			<-a.sem
			a.mu.Lock()
			delete(a.inFlight, dedupKey)
			a.lastAttempt[dedupKey] = a.nowFn()
			a.mu.Unlock()
		}()
		a.executeAutoSolve(dedupKey, issueCopy)
	}()
	return true
}

func (a *AutoInvestigator) executeAutoSolve(dedupKey string, issue *scanner.Issue) {
	if a.baseCtx.Err() != nil {
		return
	}
	if a.eng.IsIssueSuppressed(issue) || hasCoveringActiveProposal(issue, a.eng.ListProposals()) {
		return
	}

	// Pre-flight GitHub PR check BEFORE running Phase 1 AI investigation: if an
	// open PR or human-closed unmerged PR already exists on GitHub for this
	// controller+category, skip immediately (zero duplicate PRs, zero duplicate
	// notifications, zero wasted sandbox tokens).
	if a.cfg != nil && a.cfg.AgentSolverAutoPREnabled {
		if checker, ok := a.runner.(agentharness.PRChecker); ok {
			if repo, hasRepo := agentharness.ResolveRepoForIssue(a.runner.Config().EffectiveRepos(), "", issue); hasRepo {
				branch := agentharness.DeterministicPRBranch(repo.BranchPrefix, issue)
				stem := agentharness.DeterministicPRBranchStem(repo.BranchPrefix, issue)
				chkCtx, chkCancel := context.WithTimeout(a.baseCtx, 15*time.Second)
				existing, chkErr := checker.CheckExistingPR(chkCtx, repo.Key, branch, stem)
				chkCancel()
				if chkErr == nil && existing != nil && existing.Found {
					if existing.State == "open" {
						log.Printf("Auto-investigation skipped for %s/%s: open PR #%d (%s) already exists on GitHub",
							sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), existing.PRNumber, sanitizeLog(a.cfg, existing.PRURL))
						return
					}
					if existing.State == "closed" && !existing.Merged {
						log.Printf("Auto-investigation skipped for %s/%s: PR #%d was closed without merge by a human reviewer",
							sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), existing.PRNumber)
						_, _ = a.eng.AddSuppression(remediation.SuppressionRule{
							ControllerKey: scanner.ControllerKey(issue),
							Signature:     scanner.IssueSignature(issue),
							IssueID:       issue.ID,
							Namespace:     issue.Namespace,
							Kind:          issue.Kind,
							Name:          issue.Name,
							Category:      issue.Category,
							Reason:        fmt.Sprintf("PR #%d previously closed without merge by human reviewer", existing.PRNumber),
							CreatedBy:     "sre-auto-pr",
						})
						return
					}
				}
			}
		}
	}

	solveCtx, cancel := context.WithTimeout(a.baseCtx, a.solveTimeout)
	defer cancel()

	sanitizedIssue := providerIssue(a.cfg, issue)
	sol, err := a.runner.CreateSolution(solveCtx, sanitizedIssue, "")
	if err != nil {
		log.Printf("Auto-investigation failed for %s/%s: %s", sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), sanitizeLog(a.cfg, err.Error()))
		return
	}
	if a.eng.IsIssueSuppressed(issue) || hasCoveringActiveProposal(issue, a.eng.ListProposals()) {
		return
	}

	diag := sol.ToDiagnosis(issue)
	if diag == nil || a.recordNoise(issue, diag) || a.knownNoise(issue) {
		return
	}
	// Preserve issue target metadata when creating proposal.
	proposal, err := a.eng.CreateProposalForActor(issue, diag, "sre-auto-solver")
	if err != nil {
		if !errors.Is(err, remediation.ErrProposalSuppressed) {
			log.Printf("Auto-investigation proposal skipped for %s/%s: %s", sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), sanitizeLog(a.cfg, err.Error()))
		}
		return
	}
	if proposal == nil || !proposal.InvestigationComplete {
		return
	}
	// If CreateProposalForActor deduplicated against an existing open Auto-PR,
	// do not launch PhasePR or send a duplicate notification.
	if proposal.Status == remediation.StatusCompleted && strings.TrimSpace(proposal.PRURL) != "" {
		return
	}

	// Dependabot-style PhasePR: when enabled and Phase 1 returned a confident
	// GitOpsPR diagnosis with a concrete patch in an allowlisted category,
	// automatically open a branch-scoped PR using the read-only cluster SA and
	// notify the operator ONCE with the direct PR link (human still reviews & merges).
	if prRunner, ok := a.runner.(agentharness.PRRunner); ok && isAutoPREligible(a.cfg, issue, sol) {
		targetRepo, hasRepo := agentharness.ResolveRepoForIssue(a.runner.Config().EffectiveRepos(), sol.TargetRepo, sanitizedIssue)
		var branch, stem string
		if hasRepo {
			branch = agentharness.DeterministicPRBranch(targetRepo.BranchPrefix, sanitizedIssue)
			stem = agentharness.DeterministicPRBranchStem(targetRepo.BranchPrefix, sanitizedIssue)
		}
		// Second pre-flight check on the exact Phase-1-selected target repo before launching PhasePR.
		if hasRepo {
			if checker, ok := a.runner.(agentharness.PRChecker); ok {
				chkCtx, chkCancel := context.WithTimeout(a.baseCtx, 15*time.Second)
				existing, chkErr := checker.CheckExistingPR(chkCtx, targetRepo.Key, branch, stem)
				chkCancel()
				if chkErr == nil && existing != nil && existing.Found {
					if existing.State == "open" && strings.TrimSpace(existing.PRURL) != "" {
						log.Printf("Auto-PR skipped for %s/%s: reusing already-open PR #%d (%s) silently",
							sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), existing.PRNumber, sanitizeLog(a.cfg, existing.PRURL))
						if updated, recErr := a.eng.RecordPROpened(proposal.ID, "sre-auto-pr", targetRepo.Key, existing.Branch, existing.PRURL, existing.PRNumber, existing.Draft, fmt.Sprintf("Linked existing open PR #%d", existing.PRNumber)); recErr == nil && updated != nil {
							_ = a.eng.MarkNotified(updated.ID)
						}
						return
					}
					if existing.State == "closed" && !existing.Merged {
						log.Printf("Auto-PR skipped for %s/%s: PR #%d previously closed without merge", sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), existing.PRNumber)
						_, _ = a.eng.Ignore(proposal.ID, "sre-auto-pr", "PR previously closed without merge by human reviewer", 30*24*time.Hour)
						return
					}
				}
			}
		}

		prCtx, prCancel := context.WithTimeout(a.baseCtx, a.solveTimeout)
		prReq := agentharness.PRRequest{
			ProposalID:       proposal.ID,
			Issue:            sanitizedIssue,
			Harness:          sol.Harness,
			TargetRepo:       sol.TargetRepo,
			Branch:           branch,
			Draft:            a.cfg.AgentSolverAutoPRDraft,
			AutoMerge:        isAutoMergeEligible(a.cfg, issue),
			Labels:           []string{"kubebee-sre", strings.ToLower(string(issue.Category))},
			Summary:          sol.Summary,
			RootCause:        sol.RootCause,
			RemediationPlan:  sol.RemediationPlan,
			GitOpsPatch:      sol.GitOpsPatch,
			VerificationPlan: sol.VerificationPlan,
			RollbackPlan:     sol.RollbackPlan,
		}
		prRes, prErr := prRunner.CreateAndOpenPR(prCtx, prReq)
		prCancel()
		if prErr == nil && prRes != nil {
			if prRes.SkippedClosed {
				log.Printf("Auto-PR skipped for %s/%s: PR previously closed without merge by human reviewer", sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name))
				_, _ = a.eng.Ignore(proposal.ID, "sre-auto-pr", "PR previously closed without merge by human reviewer", 30*24*time.Hour)
				return
			}
			if strings.TrimSpace(prRes.PRURL) != "" {
				updated, recErr := a.eng.RecordPROpened(
					proposal.ID,
					"sre-auto-pr",
					prRes.RepoKey,
					prRes.Branch,
					prRes.PRURL,
					prRes.PRNumber,
					prRes.Draft,
					prRes.Summary,
				)
				if recErr == nil && updated != nil {
					log.Printf("Auto-PR %s for proposal %s: %s (repo=%s branch=%s draft=%v)",
						prActionLabel(prRes.Reused), sanitizeLog(a.cfg, updated.ID), sanitizeLog(a.cfg, updated.PRURL), sanitizeLog(a.cfg, updated.PRRepo), sanitizeLog(a.cfg, updated.PRBranch), updated.PRDraft)
					// Notify strictly ONCE per newly opened PR: never notify again when
					// updating an existing open PR (Reused) or if durably already notified.
					if prRes.Reused || a.eng.AlreadyNotifiedForIssueOrPR(updated) {
						_ = a.eng.MarkNotified(updated.ID)
						return
					}
					if a.notif != nil {
						prKey := "pr:" + strings.TrimSpace(updated.PRURL)
						branchKey := "branch:" + strings.TrimSpace(updated.PRBranch)
						a.mu.Lock()
						alreadyNotified := a.known[updated.ID] || a.known[prKey] || (updated.PRBranch != "" && a.known[branchKey])
						a.known[updated.ID] = true
						a.known[prKey] = true
						if updated.PRBranch != "" {
							a.known[branchKey] = true
						}
						a.mu.Unlock()
						if !alreadyNotified {
							notifyCtx, notifyCancel := context.WithTimeout(a.baseCtx, 30*time.Second)
							defer notifyCancel()
							var nErr error
							if prNotif, ok := a.notif.(prOpenedNotifier); ok {
								nErr = prNotif.NotifyPROpened(notifyCtx, updated)
							} else {
								nErr = a.notif.NotifyProposalCreated(notifyCtx, updated)
							}
							if nErr != nil {
								log.Printf("Auto-PR notification failed for proposal %s: %s", sanitizeLog(a.cfg, updated.ID), sanitizeLog(a.cfg, nErr.Error()))
							} else {
								_ = a.eng.MarkNotified(updated.ID)
							}
						}
					}
					return
				}
			}
		} else if prErr != nil {
			log.Printf("Auto-PR failed for %s/%s (falling back to pending approval proposal): %s",
				sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), sanitizeLog(a.cfg, prErr.Error()))
		}
	}

	if a.notif != nil {
		if a.eng.AlreadyNotifiedForIssueOrPR(proposal) {
			return
		}
		a.mu.Lock()
		knownSnapshot := a.known
		if knownSnapshot[proposal.ID] {
			a.mu.Unlock()
			return
		}
		a.mu.Unlock()

		notifyCtx, notifyCancel := context.WithTimeout(a.baseCtx, 30*time.Second)
		defer notifyCancel()

		a.mu.Lock()
		err = notifyNewProposal(notifyCtx, a.notif, proposal, a.known)
		a.mu.Unlock()
		if err != nil {
			log.Printf("Auto-investigation notification failed for proposal %s: %s", sanitizeLog(a.cfg, proposal.ID), sanitizeLog(a.cfg, err.Error()))
		} else {
			_ = a.eng.MarkNotified(proposal.ID)
		}
	}
	_ = dedupKey
}

// EnqueueReSolve handles operator guidance ("Suggest different action") by
// queuing a bounded Phase 1 re-investigation, calling Engine.ReviseProposal,
// and dispatching Bark/Webhook notifications only once the revised plan lands.
func (a *AutoInvestigator) EnqueueReSolve(ctx context.Context, proposalID, guidance, requestedHarness, actor string) error {
	if a == nil || a.runner == nil || a.eng == nil {
		return errors.New("agent solver is not enabled")
	}
	proposal, ok := a.eng.GetProposal(proposalID)
	if !ok || proposal == nil {
		return remediation.ErrProposalNotFound
	}
	var resolvedHarness agentharness.HarnessKind
	if strings.TrimSpace(requestedHarness) != "" {
		h, err := a.runner.Config().ResolveHarness(requestedHarness)
		if err != nil {
			return err
		}
		resolvedHarness = h
	} else {
		resolvedHarness = a.runner.Config().DefaultHarness
	}

	flightKey := "revise:" + proposalID
	a.mu.Lock()
	if a.inFlight[flightKey] {
		a.mu.Unlock()
		return nil
	}
	a.inFlight[flightKey] = true
	a.mu.Unlock()

	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			a.mu.Lock()
			delete(a.inFlight, flightKey)
			a.mu.Unlock()
		}()

		select {
		case a.sem <- struct{}{}:
		case <-a.baseCtx.Done():
			return
		}
		defer func() { <-a.sem }()

		a.executeReSolve(proposal, guidance, resolvedHarness, actor)
	}()
	return nil
}

func (a *AutoInvestigator) executeReSolve(proposal *remediation.Proposal, guidance string, harness agentharness.HarnessKind, actor string) {
	if proposal == nil || a.baseCtx.Err() != nil {
		return
	}
	solveCtx, cancel := context.WithTimeout(a.baseCtx, a.solveTimeout)
	defer cancel()

	issue := issueFromProposal(proposal)
	sanitizedIssue := providerIssue(a.cfg, issue)
	req := agentharness.SolutionRequest{
		Issue:    sanitizedIssue,
		Harness:  harness,
		Revision: uint64(maxInt(1, proposal.SolutionRevision) + 1),
	}
	if strings.TrimSpace(guidance) != "" {
		req.UserGuidance = guidance
	} else {
		req.UserGuidance = proposal.UserGuidance
	}
	if proposal.Diagnosis != nil {
		req.PreviousSummary = proposal.Diagnosis.Summary
		req.PreviousRootCause = proposal.Diagnosis.RootCause
		req.PreviousPlan = proposal.Diagnosis.RemediationPlan
		req.PreviousCommands = append([]string(nil), proposal.Diagnosis.ProposedCommands...)
		if len(req.PreviousCommands) == 0 && strings.TrimSpace(proposal.Diagnosis.ProposedCommand) != "" {
			req.PreviousCommands = []string{proposal.Diagnosis.ProposedCommand}
		}
		req.PreviousPatch = proposal.Diagnosis.GitOpsPatch
	}

	sol, err := agentharness.CreateSolutionWithGuidance(solveCtx, a.runner, req)
	if err != nil {
		log.Printf("Guided re-investigation failed for proposal %s: %s", sanitizeLog(a.cfg, proposal.ID), sanitizeLog(a.cfg, err.Error()))
		// Restore StatusSuggested back to StatusPending so operators can retry
		// "Suggest different action", Approve, Reject, or Ignore instead of
		// remaining stuck in SUGGESTED until TTL expiry.
		if latest, ok := a.eng.GetProposal(proposal.ID); ok && latest != nil && latest.Status == remediation.StatusSuggested && latest.Diagnosis != nil {
			if _, restoreErr := a.eng.ReviseProposal(proposal.ID, "sre-agent-solver", latest.Diagnosis, false); restoreErr != nil {
				log.Printf("Failed to restore pending state for proposal %s: %s", sanitizeLog(a.cfg, proposal.ID), sanitizeLog(a.cfg, restoreErr.Error()))
			}
		}
		return
	}

	latest, ok := a.eng.GetProposal(proposal.ID)
	if !ok || latest == nil || latest.Status == remediation.StatusIgnored {
		return
	}

	diag := sol.ToDiagnosis(issue)
	if diag == nil {
		return
	}
	revised, err := a.eng.ReviseProposal(proposal.ID, "sre-agent-solver", diag, true)
	if err != nil {
		log.Printf("Failed to revise proposal %s after re-investigation: %s", sanitizeLog(a.cfg, proposal.ID), sanitizeLog(a.cfg, err.Error()))
		return
	}

	if a.recordNoise(issue, diag) {
		return
	}
	if a.notif != nil {
		notifyCtx, notifyCancel := context.WithTimeout(a.baseCtx, 30*time.Second)
		defer notifyCancel()
		if err := notifyRevisedProposal(notifyCtx, a.notif, revised, a.known, &a.mu); err != nil {
			log.Printf("Failed to notify revised proposal %s: %s", sanitizeLog(a.cfg, revised.ID), sanitizeLog(a.cfg, err.Error()))
		}
	}
}

// Wait blocks until all active auto-investigation and re-solve goroutines exit
// or ctx expires. Intended for graceful shutdown and deterministic tests.
func (a *AutoInvestigator) Wait(ctx context.Context) error {
	if a == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *AutoInvestigator) LoadHistoryEntries() []scanner.HistoryEntry {
	if a == nil || a.history == nil {
		return nil
	}
	entries, err := a.history.List()
	if err != nil {
		return nil
	}
	return entries
}

func (a *AutoInvestigator) recordAndMeasurePersistence(dedupKey string, issue *scanner.Issue, historyEntries []scanner.HistoryEntry, now time.Time) (int, time.Duration) {
	a.mu.Lock()
	win, exists := a.observed[dedupKey]
	if !exists {
		win = &observationWindow{firstSeen: now}
		a.observed[dedupKey] = win
	}
	win.count++
	bestOcc := win.count
	earliest := win.firstSeen
	a.mu.Unlock()

	ctrlKey := scanner.ControllerKey(issue)
	for _, entry := range historyEntries {
		if entry.Resolved || entry.Issue == nil {
			continue
		}
		if historyEntryMatchesIssue(entry, issue, ctrlKey) {
			if entry.Occurrences > bestOcc {
				bestOcc = entry.Occurrences
			}
			if !entry.FirstSeen.IsZero() && entry.FirstSeen.Before(earliest) {
				earliest = entry.FirstSeen
			}
		}
	}

	age := now.Sub(earliest)
	if age < 0 {
		age = 0
	}
	return bestOcc, age
}

func historyEntryMatchesIssue(entry scanner.HistoryEntry, issue *scanner.Issue, ctrlKey string) bool {
	if entry.Issue == nil || issue == nil {
		return false
	}
	if entry.Issue.ID != "" && entry.Issue.ID == issue.ID {
		return true
	}
	if entry.Issue.Namespace == issue.Namespace &&
		entry.Issue.Kind == issue.Kind &&
		entry.Issue.Name == issue.Name &&
		entry.Issue.Category == issue.Category {
		return true
	}
	if ctrlKey != "" && entry.Issue.Category == issue.Category {
		entryIssue := &scanner.Issue{
			Namespace: entry.Issue.Namespace,
			Kind:      entry.Issue.Kind,
			Name:      entry.Issue.Name,
			Category:  entry.Issue.Category,
			Parent:    entry.Issue.Parent,
		}
		if scanner.ControllerKey(entryIssue) == ctrlKey {
			return true
		}
	}
	return false
}

func hasCoveringActiveProposal(issue *scanner.Issue, proposals []*remediation.Proposal) bool {
	if issue == nil {
		return false
	}
	sig := scanner.IssueSignature(issue)
	ctrlKey := scanner.ControllerKey(issue)
	branch := agentharness.DeterministicPRBranch("", issue)
	branchStem := agentharness.DeterministicPRBranchStem("", issue)
	for _, p := range proposals {
		if p == nil {
			continue
		}
		isOpenPR := p.Status == remediation.StatusCompleted &&
			strings.TrimSpace(p.PRURL) != "" &&
			(strings.TrimSpace(p.PRState) == "" || strings.EqualFold(p.PRState, "open") || strings.EqualFold(p.PRState, "draft"))
		if p.Status != remediation.StatusPending &&
			p.Status != remediation.StatusSuggested &&
			p.Status != remediation.StatusApproved &&
			p.Status != remediation.StatusExecuting &&
			!isOpenPR {
			continue
		}
		if issue.ID != "" && p.IssueID == issue.ID {
			return true
		}
		if sig != "" && p.Signature == sig {
			return true
		}
		if ctrlKey != "" && p.ControllerKey == ctrlKey {
			return true
		}
		if isOpenPR && p.PRBranch != "" {
			if strings.EqualFold(p.PRBranch, branch) || (branchStem != "" && strings.HasPrefix(p.PRBranch, branchStem)) {
				return true
			}
		}
		if p.Namespace == issue.Namespace && p.Kind == issue.Kind && p.Name == issue.Name {
			return true
		}
	}
	return false
}

func autoInvestigateDedupKey(issue *scanner.Issue) string {
	if issue == nil {
		return ""
	}
	// Key on stable controller + category so DaemonSet/Deployment pod restarts
	// or different log lines on the same workload share one in-flight slot and
	// one cooldown window, preventing duplicate investigations and PRs.
	if ctrl := scanner.ControllerKey(issue); ctrl != "" {
		return ctrl + "|" + string(issue.Category)
	}
	if sig := scanner.IssueSignature(issue); sig != "" {
		return sig
	}
	return fmt.Sprintf("%s/%s/%s/%s", issue.Namespace, issue.Kind, issue.Name, issue.Category)
}

func prActionLabel(reused bool) string {
	if reused {
		return "updated existing PR"
	}
	return "opened"
}

func notifyRevisedProposal(ctx context.Context, notif proposalCreationNotifier, proposal *remediation.Proposal, known map[string]bool, mu *sync.Mutex) error {
	if notif == nil || proposal == nil {
		return nil
	}
	revKey := fmt.Sprintf("rev:%s:%d", proposal.ID, maxInt(1, proposal.SolutionRevision))
	mu.Lock()
	if known[revKey] {
		mu.Unlock()
		return nil
	}
	known[revKey] = true
	mu.Unlock()
	return notif.NotifyProposalCreated(ctx, proposal)
}

func issueFromProposal(p *remediation.Proposal) *scanner.Issue {
	if p == nil {
		return nil
	}
	sev := scanner.SeverityHigh
	summary := ""
	if p.Diagnosis != nil {
		if p.Diagnosis.Severity != "" {
			sev = p.Diagnosis.Severity
		}
		summary = p.Diagnosis.Summary
	}
	if summary == "" {
		summary = fmt.Sprintf("Investigate %s %s/%s", p.Kind, p.Namespace, p.Name)
	}
	return &scanner.Issue{
		ID:                    p.IssueID,
		Namespace:             p.Namespace,
		Kind:                  p.Kind,
		Name:                  p.Name,
		Severity:              sev,
		Summary:               summary,
		TargetUID:             p.TargetUID,
		TargetResourceVersion: p.TargetResourceVersion,
	}
}

func cloneScannerIssue(issue *scanner.Issue) *scanner.Issue {
	if issue == nil {
		return nil
	}
	cp := *issue
	if issue.Parent != nil {
		parent := *issue.Parent
		cp.Parent = &parent
	}
	cp.Events = append([]string(nil), issue.Events...)
	cp.AffectedResources = append([]string(nil), issue.AffectedResources...)
	return &cp
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

var defaultAutoPRCategories = map[string]bool{
	strings.ToLower(string(scanner.CategoryPrometheusAlert)):           true,
	strings.ToLower(string(scanner.CategoryCrashLoop)):                 true,
	strings.ToLower(string(scanner.CategoryOOMKilled)):                 true,
	strings.ToLower(string(scanner.CategoryImagePull)):                 true,
	strings.ToLower(string(scanner.CategoryFailedScheduling)):          true,
	strings.ToLower(string(scanner.CategoryContainerConfig)):           true,
	strings.ToLower(string(scanner.CategoryHighRestarts)):              true,
	strings.ToLower(string(scanner.CategoryPodLogError)):               true,
	strings.ToLower(string(scanner.CategoryPodFailed)):                 true,
	strings.ToLower(string(scanner.CategoryDeploymentMismatch)):        true,
	strings.ToLower(string(scanner.CategoryStatefulSetMismatch)):       true,
	strings.ToLower(string(scanner.CategoryDaemonSetMismatch)):         true,
	strings.ToLower(string(scanner.CategoryReplicaSetStuck)):           true,
	strings.ToLower(string(scanner.CategoryJobFailed)):                 true,
	strings.ToLower(string(scanner.CategoryJobBackoffExceeded)):        true,
	strings.ToLower(string(scanner.CategoryJobDeadlineExceeded)):       true,
	strings.ToLower(string(scanner.CategoryCronJobFailed)):             true,
	strings.ToLower(string(scanner.CategoryCronJobMissed)):             true,
	strings.ToLower(string(scanner.CategoryPDBDisruptionsBlocked)):     true,
	strings.ToLower(string(scanner.CategoryPDBSelectorInvalid)):        true,
	strings.ToLower(string(scanner.CategoryPDBNoMatchingPods)):         true,
	strings.ToLower(string(scanner.CategoryAppUpdateAvailable)):        true,
	strings.ToLower(string(scanner.CategoryIngressBackendNotFound)):    true,
	strings.ToLower(string(scanner.CategoryIngressClassMissing)):       true,
	strings.ToLower(string(scanner.CategoryIngressPortInvalid)):        true,
	strings.ToLower(string(scanner.CategoryIngressTLSSecretMissing)):   true,
	strings.ToLower(string(scanner.CategoryNetworkPolicyOrphaned)):     true,
	strings.ToLower(string(scanner.CategoryNetworkPolicyWide)):         true,
	strings.ToLower(string(scanner.CategoryPVCPending)):                true,
	strings.ToLower(string(scanner.CategoryPVCStorageClassMissing)):    true,
	strings.ToLower(string(scanner.CategoryConfigMapReferenceMissing)): true,
	strings.ToLower(string(scanner.CategoryFalcoSecurityAlert)):        true,
}

func isAutoPREligible(cfg *config.Config, issue *scanner.Issue, sol *agentharness.Solution) bool {
	if cfg == nil || !cfg.AgentSolverAutoPREnabled || issue == nil || sol == nil {
		return false
	}
	if sol.ActionType != triage.ActionGitOpsPR {
		return false
	}
	if strings.TrimSpace(sol.GitOpsPatch) == "" {
		return false
	}
	minConf := cfg.AgentSolverAutoPRMinConfidence
	if minConf <= 0 || minConf > 1 {
		minConf = config.DefaultAgentSolverAutoPRMinConfidence
	}
	if sol.ConfidenceScore < minConf {
		return false
	}
	cat := strings.ToLower(strings.TrimSpace(string(issue.Category)))
	if len(cfg.AgentSolverAutoPRCategories) > 0 {
		for _, allowed := range cfg.AgentSolverAutoPRCategories {
			if strings.EqualFold(strings.TrimSpace(allowed), cat) || strings.TrimSpace(allowed) == "*" {
				return true
			}
		}
		return false
	}
	return defaultAutoPRCategories[cat]
}

func isAutoMergeEligible(cfg *config.Config, issue *scanner.Issue) bool {
	if cfg == nil || !cfg.AgentSolverAutoPRAutoMerge || cfg.AgentSolverAutoPRDraft || issue == nil {
		return false
	}
	cat := strings.ToLower(strings.TrimSpace(string(issue.Category)))
	for _, allowed := range cfg.AgentSolverAutoPRAutoMergeCats {
		if strings.EqualFold(strings.TrimSpace(allowed), cat) {
			return true
		}
	}
	return false
}

const (
	staleProposalGraceWindow   = 15 * time.Minute
	openPRAutoCloseGraceWindow = 24 * time.Hour
)

// isIntermittentPRCategory marks categories whose signal can flicker off
// between scans (log snippets, events, periodic jobs). Open PRs for these
// categories stay open for human review instead of being closed prematurely and
// re-opened on the next recurrence.
func isIntermittentPRCategory(cat string) bool {
	switch scanner.IssueCategory(strings.TrimSpace(cat)) {
	case scanner.CategoryPodLogError,
		scanner.CategoryWarningEvent,
		scanner.CategoryJobFailed,
		scanner.CategoryJobBackoffExceeded,
		scanner.CategoryJobDeadlineExceeded,
		scanner.CategoryCronJobFailed,
		scanner.CategoryHighRestarts:
		return true
	default:
		return false
	}
}

func reconcileResolvedProposalsAndPRs(
	ctx context.Context,
	cfg *config.Config,
	eng *remediation.Engine,
	autoInv *AutoInvestigator,
	activeIssues []*scanner.Issue,
) {
	if eng == nil {
		return
	}
	activeIDs := make(map[string]bool, len(activeIssues))
	activeSigs := make(map[string]bool, len(activeIssues))
	activeCtrlKeys := make(map[string]bool, len(activeIssues))
	for _, iss := range activeIssues {
		if iss == nil {
			continue
		}
		if iss.ID != "" {
			activeIDs[iss.ID] = true
		}
		if sig := scanner.IssueSignature(iss); sig != "" {
			activeSigs[sig] = true
		}
		if ck := scanner.ControllerKey(iss); ck != "" {
			activeCtrlKeys[ck] = true
		}
	}

	if stale, err := eng.ResolveStalePendingOlderThan(activeIDs, activeSigs, activeCtrlKeys, staleProposalGraceWindow, "scanner"); err == nil && len(stale) > 0 {
		log.Printf("Reconciled %d stale pending proposal(s) whose underlying issues resolved.", len(stale))
	}

	if cfg == nil || !cfg.AgentSolverAutoPRCloseResolved || autoInv == nil || autoInv.runner == nil {
		return
	}
	prRunner, ok := autoInv.runner.(agentharness.PRRunner)
	if !ok {
		return
	}
	now := time.Now().UTC()
	for _, p := range eng.ListOpenAutoPRs() {
		if p == nil || p.PRNumber <= 0 {
			continue
		}
		if isIntermittentPRCategory(p.Category) {
			continue
		}
		if now.Sub(p.UpdatedAt) < openPRAutoCloseGraceWindow {
			continue
		}
		if remediation.ProposalMatchesActiveSet(p, activeIDs, activeSigs, activeCtrlKeys) {
			continue
		}
		closeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		comment := fmt.Sprintf("Closing automatically via Kubebee SRE: underlying cluster issue `%s` (%s/%s) has remained resolved for over 24h in cluster scans.", p.IssueID, p.Namespace, p.Name)
		closeErr := prRunner.ClosePullRequest(closeCtx, p.PRRepo, p.PRNumber, comment)
		cancel()
		if closeErr != nil {
			log.Printf("Auto-PR close skipped/failed for PR #%d (%s): %s", p.PRNumber, sanitizeLog(cfg, p.PRRepo), sanitizeLog(cfg, closeErr.Error()))
			continue
		}
		if _, markErr := eng.MarkPRClosed(p.ID, "sre-auto-pr", "underlying issue resolved in cluster scan"); markErr == nil {
			log.Printf("Auto-PR #%d (%s) closed automatically because issue %s resolved.", p.PRNumber, sanitizeLog(cfg, p.PRRepo), sanitizeLog(cfg, p.IssueID))
		}
	}
}

func closeResolvedAlertProposals(
	ctx context.Context,
	cfg *config.Config,
	eng *remediation.Engine,
	runner agentharness.Runner,
	resolvedIDs []string,
) {
	if eng == nil || len(resolvedIDs) == 0 {
		return
	}
	if stale, err := eng.ResolvePendingByIssueIDs(resolvedIDs, "alertmanager-webhook"); err == nil && len(stale) > 0 {
		log.Printf("Alertmanager resolved %d pending proposal(s).", len(stale))
	}
	if cfg == nil || !cfg.AgentSolverAutoPRCloseResolved || runner == nil {
		return
	}
	prRunner, ok := runner.(agentharness.PRRunner)
	if !ok {
		return
	}
	idSet := make(map[string]bool, len(resolvedIDs))
	for _, id := range resolvedIDs {
		if s := strings.TrimSpace(id); s != "" {
			idSet[s] = true
		}
	}
	for _, p := range eng.ListOpenAutoPRs() {
		if p == nil || p.PRNumber <= 0 || !idSet[p.IssueID] {
			continue
		}
		closeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		comment := fmt.Sprintf("Closing automatically via Kubebee SRE: Alertmanager alert `%s` transitioned to resolved.", p.IssueID)
		closeErr := prRunner.ClosePullRequest(closeCtx, p.PRRepo, p.PRNumber, comment)
		cancel()
		if closeErr != nil {
			log.Printf("Alertmanager resolved PR close failed for PR #%d: %s", p.PRNumber, sanitizeLog(cfg, closeErr.Error()))
			continue
		}
		_, _ = eng.MarkPRClosed(p.ID, "alertmanager-webhook", "alert resolved via Alertmanager webhook")
	}
}

// ReSolveProposalFn adapts AutoInvestigator to ServerOptions.ReSolveProposal.
func (a *AutoInvestigator) ReSolveProposalFn() func(ctx context.Context, proposalID, guidance, harness, actor string) error {
	return func(ctx context.Context, proposalID, guidance, harness, actor string) error {
		return a.EnqueueReSolve(ctx, proposalID, guidance, harness, actor)
	}
}
