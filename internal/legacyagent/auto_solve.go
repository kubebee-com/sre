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
)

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
		if err := o.bark.NotifyExecutionResult(ctx, p); err != nil {
			errs = append(errs, err)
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
	return a.Enabled() && isAutoInvestigateCandidate(a.cfg, issue)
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
	if issue == nil || isSolverSelfIssue(cfg, issue) {
		return false
	}
	switch issue.Severity {
	case scanner.SeverityCritical, scanner.SeverityHigh, scanner.SeverityMedium:
		return true
	default:
		return false
	}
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
	if hasCoveringActiveProposal(issue, existingProposals) {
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

func (a *AutoInvestigator) executeAutoSolve(dedupKey string, issue *scanner.Issue) {
	if a.baseCtx.Err() != nil {
		return
	}
	solveCtx, cancel := context.WithTimeout(a.baseCtx, a.solveTimeout)
	defer cancel()

	sanitizedIssue := providerIssue(a.cfg, issue)
	sol, err := a.runner.CreateSolution(solveCtx, sanitizedIssue, "")
	if err != nil {
		log.Printf("Auto-investigation failed for %s/%s: %s", sanitizeLog(a.cfg, issue.Namespace), sanitizeLog(a.cfg, issue.Name), sanitizeLog(a.cfg, err.Error()))
		return
	}
	if a.eng.IsIssueSuppressed(issue) {
		return
	}

	diag := sol.ToDiagnosis(issue)
	if diag == nil {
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

	if a.notif != nil {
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
	for _, p := range proposals {
		if p == nil {
			continue
		}
		if p.Status != remediation.StatusPending &&
			p.Status != remediation.StatusSuggested &&
			p.Status != remediation.StatusApproved &&
			p.Status != remediation.StatusExecuting {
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
		if p.Namespace == issue.Namespace && p.Kind == issue.Kind && p.Name == issue.Name {
			return true
		}
	}
	return false
}

func autoInvestigateDedupKey(issue *scanner.Issue) string {
	if sig := scanner.IssueSignature(issue); sig != "" {
		return sig
	}
	if ctrl := scanner.ControllerKey(issue); ctrl != "" {
		return ctrl
	}
	if issue == nil {
		return ""
	}
	return fmt.Sprintf("%s/%s/%s/%s", issue.Namespace, issue.Kind, issue.Name, issue.Category)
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

// ReSolveProposalFn adapts AutoInvestigator to ServerOptions.ReSolveProposal.
func (a *AutoInvestigator) ReSolveProposalFn() func(ctx context.Context, proposalID, guidance, harness, actor string) error {
	return func(ctx context.Context, proposalID, guidance, harness, actor string) error {
		return a.EnqueueReSolve(ctx, proposalID, guidance, harness, actor)
	}
}
