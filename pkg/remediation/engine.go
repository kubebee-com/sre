package remediation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultExecutionTimeout       = 30 * time.Second
	defaultAgentExecutionTimeout  = 11 * time.Minute
	defaultVerificationTimeout    = 30 * time.Second
	defaultOutcomeObserverTimeout = 5 * time.Second
	defaultProposalTTL            = 15 * time.Minute
	defaultWorkerCount            = 1
	defaultQueueSize              = 128
	internalProposalActor         = "scanner"
	engineActor                   = "remediation-engine"
	maxExecutionErrorBytes        = 512
)

var proposalIDSequence atomic.Uint64

type Proposal struct {
	ID                    string             `json:"id"`
	IssueID               string             `json:"issue_id"`
	CreatedBy             string             `json:"created_by"`
	CreatedAt             time.Time          `json:"created_at"`
	UpdatedAt             time.Time          `json:"updated_at"`
	Namespace             string             `json:"namespace"`
	Kind                  string             `json:"kind"`
	Name                  string             `json:"name"`
	Category              string             `json:"category,omitempty"`
	Group                 string             `json:"group,omitempty"`
	ControllerKey         string             `json:"controller_key,omitempty"`
	Signature             string             `json:"signature,omitempty"`
	TargetUID             string             `json:"target_uid,omitempty"`
	TargetResourceVersion string             `json:"target_resource_version,omitempty"`
	Revision              uint64             `json:"revision"`
	SolutionRevision      int                `json:"solution_revision,omitempty"`
	InvestigationComplete bool               `json:"investigation_complete,omitempty"`
	ExpiresAt             *time.Time         `json:"expires_at,omitempty"`
	Diagnosis             *triage.Diagnosis  `json:"diagnosis"`
	Status                ProposalStatus     `json:"status"`
	UserGuidance          string             `json:"user_guidance,omitempty"`
	SuggestedBy           string             `json:"suggested_by,omitempty"`
	SuggestedAt           *time.Time         `json:"suggested_at,omitempty"`
	Revisions             []ProposalRevision `json:"revisions,omitempty"`
	SuppressionRuleID     string             `json:"suppression_rule_id,omitempty"`
	IgnoredBy             string             `json:"ignored_by,omitempty"`
	IgnoredAt             *time.Time         `json:"ignored_at,omitempty"`
	IgnoreReason          string             `json:"ignore_reason,omitempty"`
	IgnoreExpiresAt       *time.Time         `json:"ignore_expires_at,omitempty"`
	ApprovedBy            string             `json:"approved_by,omitempty"`
	ApprovedAt            *time.Time         `json:"approved_at,omitempty"`
	RejectedBy            string             `json:"rejected_by,omitempty"`
	RejectedAt            *time.Time         `json:"rejected_at,omitempty"`
	RejectionReason       string             `json:"rejection_reason,omitempty"`
	ExecutionResult       string             `json:"execution_result,omitempty"`
	ExecutionError        string             `json:"execution_error,omitempty"`
	PRURL                 string             `json:"pr_url,omitempty"`
	PRNumber              int                `json:"pr_number,omitempty"`
	PRBranch              string             `json:"pr_branch,omitempty"`
	PRRepo                string             `json:"pr_repo,omitempty"`
	PRState               string             `json:"pr_state,omitempty"`
	PRDraft               bool               `json:"pr_draft,omitempty"`
	PRClosedAt            *time.Time         `json:"pr_closed_at,omitempty"`
	NotifiedAt            *time.Time         `json:"notified_at,omitempty"`
	VerificationStatus    VerificationStatus `json:"verification_status,omitempty"`
	VerificationError     string             `json:"verification_error,omitempty"`
	rolloutGeneration     int64
	rolloutBaselineSet    bool
}

type ProposalExecutor interface {
	Execute(context.Context, *Proposal) (string, error)
}

type VerificationStatus string

const (
	VerificationStatusVerified    VerificationStatus = "VERIFIED"
	VerificationStatusFailed      VerificationStatus = "FAILED"
	VerificationStatusUnavailable VerificationStatus = "UNAVAILABLE"
	VerificationStatusUnverified  VerificationStatus = "UNVERIFIED"
)

type VerificationResult struct {
	Status  VerificationStatus
	Message string
}

type ProposalVerifier interface {
	Verify(context.Context, *Proposal) (VerificationResult, error)
}

type OutcomeObserver interface {
	ObserveOutcome(context.Context, *Proposal) error
}

type proposalValidator interface {
	Validate(context.Context, *Proposal) error
}

type EngineOptions struct {
	Store            ProposalStore
	Executor         ProposalExecutor
	WorkerCount      int
	QueueSize        int
	ExecutionTimeout time.Duration
	ProposalTTL      time.Duration
}

// EngineVerificationOptions configures optional verification, learning, and
// long-running agent execution options without changing the legacy
// EngineOptions field layout. Non-positive timeouts use bounded defaults.
type EngineVerificationOptions struct {
	Verifier               ProposalVerifier
	OutcomeObserver        OutcomeObserver
	TerminalObserver       OutcomeObserver // Best-effort audit of every durable terminal transition.
	VerificationTimeout    time.Duration
	OutcomeObserverTimeout time.Duration
	AgentExecutionTimeout  time.Duration
}

type Engine struct {
	noise                  triage.NoiseVerdicts
	persistenceErrors      atomic.Uint64
	store                  ProposalStore
	executor               ProposalExecutor
	verifier               ProposalVerifier
	outcomeObserver        OutcomeObserver
	terminalObserver       OutcomeObserver
	terminalSlots          chan struct{}
	outcomeSlots           chan struct{}
	workerContext          context.Context
	workerCancel           context.CancelFunc
	queue                  chan string
	workers                sync.WaitGroup
	createMu               sync.Mutex
	fallbackSuppressionsMu sync.RWMutex
	fallbackSuppressions   map[string]*SuppressionRule
	closeOnce              sync.Once
	closed                 chan struct{}
	executionTimeout       time.Duration
	agentExecutionTimeout  time.Duration
	verificationTimeout    time.Duration
	outcomeObserverTimeout time.Duration
	proposalTTL            time.Duration
	closeErr               error
}

func NewEngine(client kubernetes.Interface) *Engine {
	return NewEngineWithOptions(client, EngineOptions{})
}

func NewEngineWithStore(client kubernetes.Interface, store ProposalStore) *Engine {
	return NewEngineWithOptions(client, EngineOptions{Store: store})
}

func NewEngineWithOptions(client kubernetes.Interface, options EngineOptions) *Engine {
	return NewEngineWithVerificationOptions(client, options, EngineVerificationOptions{})
}

// NewEngineWithVerificationOptions constructs an engine with explicit outcome
// verification and observation behavior.
func NewEngineWithVerificationOptions(client kubernetes.Interface, options EngineOptions, verificationOptions EngineVerificationOptions) *Engine {
	store := options.Store
	if store == nil {
		store = NewMemoryProposalStore()
	}
	executor := options.Executor
	if executor == nil {
		executor = NewExecutor(client)
	}
	verifier := verificationOptions.Verifier
	if verifier == nil {
		if executorVerifier, ok := executor.(ProposalVerifier); ok {
			verifier = executorVerifier
		}
	}
	workerCount := options.WorkerCount
	if workerCount <= 0 {
		workerCount = defaultWorkerCount
	}
	queueSize := options.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	executionTimeout := options.ExecutionTimeout
	if executionTimeout <= 0 {
		executionTimeout = defaultExecutionTimeout
	}
	agentExecutionTimeout := verificationOptions.AgentExecutionTimeout
	if agentExecutionTimeout <= 0 {
		agentExecutionTimeout = defaultAgentExecutionTimeout
		if executionTimeout > agentExecutionTimeout {
			agentExecutionTimeout = executionTimeout
		}
	}
	proposalTTL := options.ProposalTTL
	if proposalTTL <= 0 {
		proposalTTL = defaultProposalTTL
	}
	verificationTimeout := verificationOptions.VerificationTimeout
	if verificationTimeout <= 0 {
		verificationTimeout = defaultVerificationTimeout
	}
	outcomeObserverTimeout := verificationOptions.OutcomeObserverTimeout
	if outcomeObserverTimeout <= 0 {
		outcomeObserverTimeout = defaultOutcomeObserverTimeout
	}
	workerContext, workerCancel := context.WithCancel(context.Background())
	engine := &Engine{
		store:                  store,
		executor:               executor,
		verifier:               verifier,
		outcomeObserver:        verificationOptions.OutcomeObserver,
		terminalObserver:       verificationOptions.TerminalObserver,
		terminalSlots:          make(chan struct{}, 4),
		outcomeSlots:           make(chan struct{}, 4),
		workerContext:          workerContext,
		workerCancel:           workerCancel,
		queue:                  make(chan string, queueSize),
		closed:                 make(chan struct{}),
		executionTimeout:       executionTimeout,
		agentExecutionTimeout:  agentExecutionTimeout,
		verificationTimeout:    verificationTimeout,
		outcomeObserverTimeout: outcomeObserverTimeout,
		proposalTTL:            proposalTTL,
	}
	// Capture recovery state before exposing the engine to new approvals. Reading
	// it later could misclassify a newly executing action as an interrupted one.
	proposals, recoveryErr := store.List()
	engine.startWorkers(workerCount)
	engine.workers.Add(1)
	go func() {
		defer engine.workers.Done()
		engine.recoverApprovedWork(proposals, recoveryErr)
	}()
	return engine
}

func (e *Engine) startWorkers(count int) {
	for index := 0; index < count; index++ {
		e.workers.Add(1)
		go e.worker()
	}
}

func (e *Engine) recoverApprovedWork(proposals []*Proposal, err error) {
	if err != nil {
		log.Printf("Remediation: Failed to list stored proposals for recovery: %v", err)
		return
	}
	log.Printf("Remediation: evaluating %d stored proposals for recovery...", len(proposals))
	for _, proposal := range proposals {
		if e.workerContext.Err() != nil {
			return
		}
		if proposalExpired(proposal, time.Now().UTC()) {
			switch proposal.Status {
			case StatusPending:
				_, _ = e.transition(proposal.ID, StatusPending, StatusExpired, func(updated *Proposal) error {
					updated.ExecutionError = safeExecutionError(ErrProposalExpired)
					return nil
				}, AuditEvent{Type: AuditEventExpire, Actor: engineActor, Message: safeExecutionError(ErrProposalExpired)})
			case StatusApproved:
				_, _ = e.transition(proposal.ID, StatusApproved, StatusExpired, func(updated *Proposal) error {
					updated.ExecutionError = safeExecutionError(ErrProposalExpired)
					return nil
				}, AuditEvent{Type: AuditEventExpire, Actor: engineActor, Message: safeExecutionError(ErrProposalExpired)})
			}
			continue
		}
		switch proposal.Status {
		case StatusApproved:
			e.enqueue(proposal.ID, nil)
		case StatusExecuting:
			// A process cannot prove whether an interrupted mutation completed.
			// Keep the durable record failed and require reconciliation rather than
			// replaying a potentially destructive action automatically.
			_, _ = e.transition(proposal.ID, StatusExecuting, StatusFailed, func(updated *Proposal) error {
				updated.ExecutionError = "execution interrupted; reconciliation required"
				return nil
			}, AuditEvent{Type: AuditEventFailure, Actor: engineActor, Message: "execution interrupted; reconciliation required"})
		}
	}
}

// CreateProposal keeps the historical internal scanner API. External callers
// should use CreateProposalForActor so the authenticated actor is explicit.
func (e *Engine) CreateProposal(issue *scanner.Issue, diag *triage.Diagnosis) *Proposal {
	proposal, _ := e.CreateProposalForActor(issue, diag, internalProposalActor)
	return proposal
}

func (e *Engine) CreateProposalForActor(issue *scanner.Issue, diag *triage.Diagnosis, actor string) (*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, ErrActorRequired
	}
	if issue == nil || triage.ValidateDiagnosis(diag, issue.ID) != nil {
		return nil, errors.New("invalid proposal diagnosis")
	}
	// An explicitly requested diagnosis can still be inspected by its caller.
	// Keep its decision available to automatic scans of the same evidence.
	if diag.IsNoise() {
		e.RecordNoise(issue, diag)
	}
	if proposalTargetsRequired(diag.ActionType) && (strings.TrimSpace(issue.TargetUID) == "" || strings.TrimSpace(issue.TargetResourceVersion) == "") {
		return nil, ErrMissingPrecondition
	}

	e.createMu.Lock()
	defer e.createMu.Unlock()
	if _, suppressed := e.MatchingSuppression(issue); suppressed {
		return nil, ErrProposalSuppressed
	}
	proposals, err := e.store.List()
	if err != nil {
		return nil, fmt.Errorf("list proposals: %w", err)
	}
	group := string(issue.Group)
	if group == "" {
		group = string(scanner.ResolveFindingGroup(issue.Category))
	}
	ctrlKey := scanner.ControllerKey(issue)
	sig := scanner.IssueSignature(issue)
	now := time.Now().UTC()
	for _, existing := range proposals {
		if !isActiveProposalStatus(existing.Status) && !isOpenAutoPRProposal(existing) {
			continue
		}
		if activeProposalMatchesIssue(existing, issue, ctrlKey, sig) {
			return existing, nil
		}
	}

	proposal := &Proposal{
		ID:                    newProposalID(),
		IssueID:               issue.ID,
		CreatedBy:             actor,
		CreatedAt:             now,
		UpdatedAt:             now,
		Namespace:             issue.Namespace,
		Kind:                  issue.Kind,
		Name:                  issue.Name,
		Category:              string(issue.Category),
		Group:                 group,
		ControllerKey:         ctrlKey,
		Signature:             sig,
		TargetUID:             issue.TargetUID,
		TargetResourceVersion: issue.TargetResourceVersion,
		Revision:              1,
		SolutionRevision:      1,
		InvestigationComplete: isDiagnosisInvestigated(diag),
		Diagnosis:             cloneDiagnosis(diag),
		Status:                StatusPending,
	}
	expiresAt := now.Add(e.proposalTTL)
	proposal.ExpiresAt = &expiresAt
	if err := e.store.Create(proposal); err != nil {
		return nil, fmt.Errorf("create proposal: %w", err)
	}
	return e.store.Get(proposal.ID)
}

// PersistenceErrors reports failed durable state transitions, without raw errors.
func (e *Engine) PersistenceErrors() uint64 { return e.persistenceErrors.Load() }

func (e *Engine) ListProposalsWithError() ([]*Proposal, error) { return e.store.List() }

func (e *Engine) ListProposals() []*Proposal {
	proposals, err := e.store.List()
	if err != nil {
		return nil
	}
	return proposals
}

func (e *Engine) GetProposal(id string) (*Proposal, bool) {
	proposal, err := e.store.Get(id)
	return proposal, err == nil
}

func (e *Engine) ListAuditEvents(proposalID string) ([]AuditEvent, error) {
	return e.store.ListAuditEvents(proposalID)
}

// Approve durably records the approval before queueing execution. The target
// is validated once here and again immediately before the worker mutates it.
func (e *Engine) Approve(ctx context.Context, id, approvedBy string) (*Proposal, error) {
	approvedBy = strings.TrimSpace(approvedBy)
	if approvedBy == "" {
		return nil, ErrActorRequired
	}
	if ctx == nil {
		ctx = context.Background()
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	if proposalExpired(proposal, time.Now().UTC()) {
		expired, transitionErr := e.transition(id, StatusPending, StatusExpired, func(updated *Proposal) error {
			updated.ExecutionError = safeExecutionError(ErrProposalExpired)
			return nil
		}, AuditEvent{Type: AuditEventExpire, Actor: approvedBy, Message: safeExecutionError(ErrProposalExpired)})
		if transitionErr != nil {
			return nil, ErrProposalExpired
		}
		return expired, ErrProposalExpired
	}
	if proposal.Diagnosis != nil && proposalTargetsRequired(proposal.Diagnosis.ActionType) && (strings.TrimSpace(proposal.TargetUID) == "" || strings.TrimSpace(proposal.TargetResourceVersion) == "") {
		stale, transitionErr := e.transition(id, StatusPending, StatusStale, func(updated *Proposal) error {
			updated.ExecutionError = safeExecutionError(ErrMissingPrecondition)
			return nil
		}, AuditEvent{Type: AuditEventStale, Actor: approvedBy, Message: safeExecutionError(ErrMissingPrecondition)})
		if transitionErr != nil {
			return nil, ErrMissingPrecondition
		}
		return stale, ErrMissingPrecondition
	}
	if validator, ok := e.executor.(proposalValidator); ok {
		if err := validator.Validate(ctx, proposal); err != nil {
			if errors.Is(err, ErrStalePrecondition) || errors.Is(err, ErrMissingPrecondition) {
				stale, transitionErr := e.transition(id, StatusPending, StatusStale, func(updated *Proposal) error {
					updated.ExecutionError = safeExecutionError(err)
					return nil
				}, AuditEvent{Type: AuditEventStale, Actor: approvedBy, Message: safeExecutionError(err)})
				if transitionErr != nil {
					return nil, err
				}
				return stale, err
			}
			if errors.Is(err, ErrProtectedTarget) || errors.Is(err, ErrForceDeletion) {
				rejected, transitionErr := e.transition(id, StatusPending, StatusRejected, func(updated *Proposal) error {
					updated.RejectionReason = safeExecutionError(err)
					updated.ExecutionError = safeExecutionError(err)
					return nil
				}, AuditEvent{Type: AuditEventReject, Actor: approvedBy, Reason: safeExecutionError(err)})
				if transitionErr != nil {
					return nil, err
				}
				return rejected, err
			}
			return nil, err
		}
	}

	now := time.Now().UTC()
	approved, err := e.transition(id, StatusPending, StatusApproved, func(updated *Proposal) error {
		updated.ApprovedBy = approvedBy
		updated.ApprovedAt = &now
		return nil
	}, AuditEvent{Type: AuditEventApprove, Actor: approvedBy})
	if err != nil {
		return nil, err
	}
	// An approval remains durable even if the request context is cancelled.
	// The context only controls how long this call waits to enqueue the work.
	if err := e.enqueue(id, ctx); err != nil {
		return approved, err
	}
	return approved, nil
}

// RecordPROpened transitions a pending proposal to COMPLETED once an autonomous
// PhasePR GitOps PR has been created and tracks the live PR metadata for dedup
// and stale-PR lifecycle management.
func (e *Engine) RecordPROpened(id, actor, repo, branch, prURL string, prNumber int, draft bool, summary string) (*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, ErrActorRequired
	}
	prURL = strings.TrimSpace(prURL)
	if prURL == "" {
		return nil, errors.New("pr URL is required")
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != StatusPending {
		return nil, fmt.Errorf("%w: %s to %s", ErrInvalidTransition, proposal.Status, StatusCompleted)
	}
	prState := "open"
	if draft {
		prState = "draft"
	}
	msg := strings.TrimSpace(summary)
	if msg == "" {
		msg = fmt.Sprintf("Opened %s PR #%d (%s)", prState, prNumber, prURL)
	}
	return e.transition(id, StatusPending, StatusCompleted, func(updated *Proposal) error {
		updated.PRURL = prURL
		updated.PRNumber = prNumber
		updated.PRBranch = strings.TrimSpace(branch)
		updated.PRRepo = strings.TrimSpace(repo)
		updated.PRState = prState
		updated.PRDraft = draft
		updated.PRClosedAt = nil
		updated.ExecutionResult = sanitizer.DefaultRedactor().SanitizeText(msg)
		updated.ExecutionError = ""
		updated.ExpiresAt = nil
		return nil
	}, AuditEvent{Type: AuditEventAutoPR, Actor: actor, Message: msg})
}

// MarkNotified durably records that the operator has been notified for this
// proposal/PR so restarts never send duplicate push notifications.
func (e *Engine) MarkNotified(id string) error {
	proposal, err := e.store.Get(id)
	if err != nil {
		return err
	}
	if proposal.NotifiedAt != nil && !proposal.NotifiedAt.IsZero() {
		return nil
	}
	now := time.Now().UTC()
	_, err = e.transition(id, proposal.Status, proposal.Status, func(updated *Proposal) error {
		updated.NotifiedAt = &now
		return nil
	}, AuditEvent{Type: AuditEventNotify, Actor: engineActor, Message: "operator notified"})
	return err
}

// AlreadyNotifiedForIssueOrPR reports whether a durable notification was already
// sent for the same PR URL, PR branch, or an active/open-PR proposal covering
// the same issue or (controller, category).
func (e *Engine) AlreadyNotifiedForIssueOrPR(target *Proposal) bool {
	if e == nil || target == nil {
		return false
	}
	if target.NotifiedAt != nil && !target.NotifiedAt.IsZero() {
		return true
	}
	proposals, err := e.store.List()
	if err != nil {
		return false
	}
	targetPRURL := strings.TrimSpace(target.PRURL)
	targetBranch := strings.TrimSpace(target.PRBranch)
	for _, existing := range proposals {
		if existing == nil {
			continue
		}
		alreadySent := (existing.NotifiedAt != nil && !existing.NotifiedAt.IsZero()) ||
			(existing.ID != target.ID && strings.TrimSpace(existing.PRURL) != "")
		if !alreadySent {
			continue
		}
		if existing.ID == target.ID {
			return true
		}
		if targetPRURL != "" && strings.EqualFold(strings.TrimSpace(existing.PRURL), targetPRURL) {
			return true
		}
		if targetBranch != "" && strings.EqualFold(strings.TrimSpace(existing.PRBranch), targetBranch) {
			return true
		}
		if !isActiveProposalStatus(existing.Status) && !isOpenAutoPRProposal(existing) {
			continue
		}
		if target.IssueID != "" && existing.IssueID == target.IssueID {
			return true
		}
		if target.Signature != "" && existing.Signature == target.Signature {
			return true
		}
		if target.ControllerKey != "" && existing.ControllerKey == target.ControllerKey &&
			target.Category != "" && existing.Category == target.Category {
			return true
		}
	}
	return false
}

// MarkPRClosed marks a tracked open Auto-PR proposal as closed and stale so
// future genuine recurrences are no longer deduplicated against the closed PR.
func (e *Engine) MarkPRClosed(id, actor, reason string) (*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, ErrActorRequired
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	if proposal.Status != StatusCompleted {
		return nil, fmt.Errorf("%w: %s to %s", ErrInvalidTransition, proposal.Status, StatusStale)
	}
	now := time.Now().UTC()
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "underlying issue resolved; PR closed"
	}
	return e.transition(id, StatusCompleted, StatusStale, func(updated *Proposal) error {
		updated.PRState = "closed"
		updated.PRClosedAt = &now
		return nil
	}, AuditEvent{Type: AuditEventPRClosed, Actor: actor, Reason: reason, Message: reason})
}

// ListOpenAutoPRs returns all proposals with a currently open or draft Auto-PR.
func (e *Engine) ListOpenAutoPRs() []*Proposal {
	proposals, err := e.store.List()
	if err != nil {
		return nil
	}
	out := make([]*Proposal, 0)
	for _, p := range proposals {
		if isOpenAutoPRProposal(p) {
			out = append(out, p)
		}
	}
	return out
}

// ResolveStalePending marks PENDING_APPROVAL proposals whose underlying issues
// are no longer present in a full cluster scan as STALE, preventing stale
// approval queue buildup. Returns the proposals transitioned to STALE.
func (e *Engine) ResolveStalePending(activeIDs, activeSigs, activeCtrlKeys map[string]bool, actor string) ([]*Proposal, error) {
	return e.ResolveStalePendingOlderThan(activeIDs, activeSigs, activeCtrlKeys, 0, actor)
}

// ResolveStalePendingOlderThan marks PENDING_APPROVAL proposals older than
// minAge whose underlying issues are no longer present in a full scan as STALE.
func (e *Engine) ResolveStalePendingOlderThan(activeIDs, activeSigs, activeCtrlKeys map[string]bool, minAge time.Duration, actor string) ([]*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = engineActor
	}
	proposals, err := e.store.List()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	resolved := make([]*Proposal, 0)
	for _, p := range proposals {
		if p == nil || p.Status != StatusPending {
			continue
		}
		if minAge > 0 && now.Sub(p.CreatedAt) < minAge {
			continue
		}
		if proposalMatchesActiveSet(p, activeIDs, activeSigs, activeCtrlKeys) {
			continue
		}
		stale, transitionErr := e.transition(p.ID, StatusPending, StatusStale, func(updated *Proposal) error {
			updated.ExecutionError = "issue resolved in cluster scan"
			return nil
		}, AuditEvent{Type: AuditEventStale, Actor: actor, Message: "issue resolved in cluster scan"})
		if transitionErr == nil && stale != nil {
			resolved = append(resolved, stale)
		}
	}
	return resolved, nil
}

// ResolvePendingByIssueIDs marks PENDING_APPROVAL proposals matching any of
// resolvedIssueIDs as STALE immediately (used on explicit Alertmanager resolved).
func (e *Engine) ResolvePendingByIssueIDs(resolvedIssueIDs []string, actor string) ([]*Proposal, error) {
	if len(resolvedIssueIDs) == 0 {
		return nil, nil
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = engineActor
	}
	idSet := make(map[string]bool, len(resolvedIssueIDs))
	for _, id := range resolvedIssueIDs {
		if s := strings.TrimSpace(id); s != "" {
			idSet[s] = true
		}
	}
	proposals, err := e.store.List()
	if err != nil {
		return nil, err
	}
	resolved := make([]*Proposal, 0)
	for _, p := range proposals {
		if p == nil || p.Status != StatusPending || !idSet[p.IssueID] {
			continue
		}
		stale, transitionErr := e.transition(p.ID, StatusPending, StatusStale, func(updated *Proposal) error {
			updated.ExecutionError = "alert resolved via Alertmanager webhook"
			return nil
		}, AuditEvent{Type: AuditEventStale, Actor: actor, Message: "alert resolved via Alertmanager webhook"})
		if transitionErr == nil && stale != nil {
			resolved = append(resolved, stale)
		}
	}
	return resolved, nil
}

// ProposalMatchesActiveSet reports whether a proposal corresponds to any active
// issue in the current full-scan sets.
func ProposalMatchesActiveSet(p *Proposal, activeIDs, activeSigs, activeCtrlKeys map[string]bool) bool {
	return proposalMatchesActiveSet(p, activeIDs, activeSigs, activeCtrlKeys)
}

func proposalMatchesActiveSet(p *Proposal, activeIDs, activeSigs, activeCtrlKeys map[string]bool) bool {
	if p == nil {
		return false
	}
	if p.IssueID != "" && activeIDs[p.IssueID] {
		return true
	}
	if p.Signature != "" && activeSigs[p.Signature] {
		return true
	}
	if p.ControllerKey != "" && activeCtrlKeys[p.ControllerKey] {
		return true
	}
	return false
}

func isOpenAutoPRProposal(p *Proposal) bool {
	if p == nil || p.Status != StatusCompleted || strings.TrimSpace(p.PRURL) == "" {
		return false
	}
	state := strings.ToLower(strings.TrimSpace(p.PRState))
	return state == "" || state == "open" || state == "draft"
}

// Reject rejects the proposal with an optional reason.
func (e *Engine) Reject(id, rejectedBy string, reasons ...string) (*Proposal, error) {
	rejectedBy = strings.TrimSpace(rejectedBy)
	if rejectedBy == "" {
		return nil, ErrActorRequired
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	if proposalExpired(proposal, time.Now().UTC()) && (proposal.Status == StatusPending || proposal.Status == StatusSuggested) {
		expired, transitionErr := e.transition(id, proposal.Status, StatusExpired, func(updated *Proposal) error {
			updated.ExecutionError = safeExecutionError(ErrProposalExpired)
			return nil
		}, AuditEvent{Type: AuditEventExpire, Actor: rejectedBy, Message: safeExecutionError(ErrProposalExpired)})
		if transitionErr != nil {
			return nil, ErrProposalExpired
		}
		return expired, ErrProposalExpired
	}
	now := time.Now().UTC()
	return e.transition(id, proposal.Status, StatusRejected, func(updated *Proposal) error {
		updated.RejectedBy = rejectedBy
		updated.RejectedAt = &now
		if len(reasons) > 0 {
			updated.RejectionReason = strings.TrimSpace(reasons[0])
		}
		return nil
	}, AuditEvent{Type: AuditEventReject, Actor: rejectedBy, Reason: firstReason(reasons)})
}

// SuggestAction captures operator guidance and marks the proposal as actively
// awaiting AI re-investigation without allowing duplicate scan proposals.
func (e *Engine) SuggestAction(id, actor, guidance string) (*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, ErrActorRequired
	}
	guidance = strings.TrimSpace(guidance)
	if guidance == "" {
		return nil, ErrInvalidGuidance
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if proposal.Status == StatusPending && proposalExpired(proposal, now) {
		expired, transitionErr := e.transition(id, StatusPending, StatusExpired, func(updated *Proposal) error {
			updated.ExecutionError = safeExecutionError(ErrProposalExpired)
			return nil
		}, AuditEvent{Type: AuditEventExpire, Actor: actor, Message: safeExecutionError(ErrProposalExpired)})
		if transitionErr != nil {
			return nil, ErrProposalExpired
		}
		return expired, ErrProposalExpired
	}
	if proposal.Status != StatusPending && proposal.Status != StatusRejected {
		return nil, fmt.Errorf("%w: %s to %s", ErrInvalidTransition, proposal.Status, StatusSuggested)
	}
	return e.transition(id, proposal.Status, StatusSuggested, func(updated *Proposal) error {
		updated.UserGuidance = guidance
		updated.SuggestedBy = actor
		updated.SuggestedAt = &now
		updated.InvestigationComplete = false
		return nil
	}, AuditEvent{Type: AuditEventSuggest, Actor: actor, Reason: guidance})
}

// ReviseProposal snapshots the current diagnosis, installs the revised AI
// diagnosis, bumps SolutionRevision, and moves the proposal back to PENDING_APPROVAL.
func (e *Engine) ReviseProposal(id, actor string, diag *triage.Diagnosis, investigationComplete bool) (*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, ErrActorRequired
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	if triage.ValidateDiagnosis(diag, proposal.IssueID) != nil {
		return nil, errors.New("invalid proposal diagnosis")
	}
	if proposalTargetsRequired(diag.ActionType) && (strings.TrimSpace(proposal.TargetUID) == "" || strings.TrimSpace(proposal.TargetResourceVersion) == "") {
		return nil, ErrMissingPrecondition
	}
	if proposal.Status != StatusSuggested && proposal.Status != StatusRejected && proposal.Status != StatusPending {
		return nil, fmt.Errorf("%w: %s to %s", ErrInvalidTransition, proposal.Status, StatusPending)
	}
	now := time.Now().UTC()
	return e.transition(id, proposal.Status, StatusPending, func(updated *Proposal) error {
		currentRev := updated.SolutionRevision
		if currentRev <= 0 {
			currentRev = 1
		}
		updated.Revisions = append(updated.Revisions, ProposalRevision{
			SolutionRevision: currentRev,
			Diagnosis:        cloneDiagnosis(updated.Diagnosis),
			UserGuidance:     updated.UserGuidance,
			SuggestedBy:      updated.SuggestedBy,
			RejectedBy:       updated.RejectedBy,
			RejectionReason:  updated.RejectionReason,
			RecordedAt:       now,
		})
		updated.Diagnosis = cloneDiagnosis(diag)
		updated.SolutionRevision = currentRev + 1
		updated.InvestigationComplete = investigationComplete
		updated.RejectedBy = ""
		updated.RejectedAt = nil
		updated.RejectionReason = ""
		updated.ExecutionResult = ""
		updated.ExecutionError = ""
		updated.VerificationStatus = ""
		updated.VerificationError = ""
		expiresAt := now.Add(e.proposalTTL)
		updated.ExpiresAt = &expiresAt
		return nil
	}, AuditEvent{Type: AuditEventRevise, Actor: actor, Message: fmt.Sprintf("revised solution to revision %d", max(1, proposal.SolutionRevision)+1)})
}

// Ignore marks the proposal IGNORED and records a persistent suppression rule
// keyed on controller/signature with an optional TTL (ttl <= 0 is permanent).
func (e *Engine) Ignore(id, actor, reason string, ttl time.Duration) (*Proposal, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil, ErrActorRequired
	}
	proposal, err := e.store.Get(id)
	if err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	now := time.Now().UTC()
	ruleID := newSuppressionID()
	var expPtr *time.Time
	if ttl > 0 {
		exp := now.Add(ttl)
		expPtr = &exp
	}
	ctrlKey := strings.TrimSpace(proposal.ControllerKey)
	if ctrlKey == "" {
		ctrlKey = scanner.ControllerKey(&scanner.Issue{
			ID:        proposal.IssueID,
			Namespace: proposal.Namespace,
			Kind:      proposal.Kind,
			Name:      proposal.Name,
		})
	}
	sig := strings.TrimSpace(proposal.Signature)
	rule := &SuppressionRule{
		ID:               ruleID,
		ControllerKey:    ctrlKey,
		Signature:        sig,
		IssueID:          proposal.IssueID,
		Namespace:        proposal.Namespace,
		Kind:             proposal.Kind,
		Name:             proposal.Name,
		Category:         scanner.IssueCategory(proposal.Category),
		Reason:           reason,
		CreatedBy:        actor,
		CreatedAt:        now,
		ExpiresAt:        expPtr,
		SourceProposalID: proposal.ID,
	}
	ignored, err := e.transition(id, proposal.Status, StatusIgnored, func(updated *Proposal) error {
		updated.SuppressionRuleID = ruleID
		updated.IgnoredBy = actor
		updated.IgnoredAt = &now
		updated.IgnoreReason = reason
		updated.IgnoreExpiresAt = expPtr
		return nil
	}, AuditEvent{Type: AuditEventIgnore, Actor: actor, Reason: reason})
	if err != nil {
		return nil, err
	}
	if err := e.upsertSuppression(rule); err != nil {
		return ignored, err
	}
	return ignored, nil
}

// AddSuppression creates or updates a persistent suppression rule directly.
func (e *Engine) AddSuppression(rule SuppressionRule) (*SuppressionRule, error) {
	rule.CreatedBy = strings.TrimSpace(rule.CreatedBy)
	if rule.CreatedBy == "" {
		return nil, ErrActorRequired
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = newSuppressionID()
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}
	copy := cloneSuppressionRule(&rule)
	if err := e.upsertSuppression(copy); err != nil {
		return nil, err
	}
	return sanitizeSuppressionForStore(copy), nil
}

// ListSuppressions returns all active (non-expired) suppression rules.
func (e *Engine) ListSuppressions() ([]*SuppressionRule, error) {
	rules, err := e.rawSuppressions()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	active := make([]*SuppressionRule, 0, len(rules))
	for _, rule := range rules {
		if rule == nil || suppressionExpired(rule, now) {
			continue
		}
		active = append(active, cloneSuppressionRule(rule))
	}
	return active, nil
}

// DeleteSuppression removes a suppression rule by ID and records an audit entry.
func (e *Engine) DeleteSuppression(id, actor string) error {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return ErrActorRequired
	}
	if store, ok := e.store.(SuppressionStore); ok {
		return store.DeleteSuppression(id, actor)
	}
	e.fallbackSuppressionsMu.Lock()
	defer e.fallbackSuppressionsMu.Unlock()
	if e.fallbackSuppressions == nil || e.fallbackSuppressions[id] == nil {
		return ErrSuppressionNotFound
	}
	delete(e.fallbackSuppressions, id)
	return nil
}

// MatchingSuppression returns the first active suppression rule matching issue.
func (e *Engine) MatchingSuppression(issue *scanner.Issue) (*SuppressionRule, bool) {
	if issue == nil {
		return nil, false
	}
	rules, err := e.rawSuppressions()
	if err != nil {
		return nil, false
	}
	now := time.Now().UTC()
	for _, rule := range rules {
		if suppressionMatchesIssue(rule, issue, now) {
			return cloneSuppressionRule(rule), true
		}
	}
	return nil, false
}

// RecordNoise shares the solver verdict with scheduled and webhook scans.
func (e *Engine) RecordNoise(issue *scanner.Issue, diag *triage.Diagnosis) bool {
	return e != nil && e.noise.Record(issue, diag, time.Now())
}

// KnownNoise checks only the current evidence, never an entire controller.
func (e *Engine) KnownNoise(issue *scanner.Issue) bool {
	return e != nil && e.noise.Contains(issue, time.Now())
}

// IsIssueSuppressed reports whether issue is currently suppressed by any active ignore rule.
func (e *Engine) IsIssueSuppressed(issue *scanner.Issue) bool {
	_, ok := e.MatchingSuppression(issue)
	return ok
}

func (e *Engine) upsertSuppression(rule *SuppressionRule) error {
	if store, ok := e.store.(SuppressionStore); ok {
		return store.UpsertSuppression(rule)
	}
	e.fallbackSuppressionsMu.Lock()
	defer e.fallbackSuppressionsMu.Unlock()
	if e.fallbackSuppressions == nil {
		e.fallbackSuppressions = make(map[string]*SuppressionRule)
	}
	e.fallbackSuppressions[rule.ID] = sanitizeSuppressionForStore(rule)
	return nil
}

func (e *Engine) rawSuppressions() ([]*SuppressionRule, error) {
	if store, ok := e.store.(SuppressionStore); ok {
		return store.ListSuppressions()
	}
	e.fallbackSuppressionsMu.RLock()
	defer e.fallbackSuppressionsMu.RUnlock()
	list := make([]*SuppressionRule, 0, len(e.fallbackSuppressions))
	for _, rule := range e.fallbackSuppressions {
		list = append(list, cloneSuppressionRule(rule))
	}
	return list, nil
}

func (e *Engine) enqueue(id string, ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-e.closed:
		return errors.New("remediation engine is closed")
	case e.queue <- id:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) worker() {
	defer e.workers.Done()
	for {
		select {
		case <-e.workerContext.Done():
			return
		case id := <-e.queue:
			e.executeProposal(id)
		}
	}
}

func (e *Engine) executeProposal(id string) {
	proposal, err := e.store.Get(id)
	if err != nil || proposal.Status != StatusApproved {
		return
	}
	if proposalExpired(proposal, time.Now().UTC()) {
		_, _ = e.transition(id, StatusApproved, StatusExpired, func(updated *Proposal) error {
			updated.ExecutionError = safeExecutionError(ErrProposalExpired)
			return nil
		}, AuditEvent{Type: AuditEventExpire, Actor: engineActor, Message: safeExecutionError(ErrProposalExpired)})
		return
	}
	executing, err := e.transition(id, StatusApproved, StatusExecuting, nil, AuditEvent{Type: AuditEventExecution, Actor: engineActor, Message: "execution started"})
	if err != nil {
		return
	}
	executionContext, cancelExecution := context.WithTimeout(e.workerContext, e.executionTimeoutForProposal(executing))
	result, executionErr := e.executor.Execute(executionContext, executing)
	cancelExecution()
	if executionErr != nil {
		e.finishExecution(id, executionErr, result)
		return
	}
	verificationContext, cancelVerification := context.WithTimeout(e.workerContext, e.verificationTimeout)
	completed, verified := e.finishVerifiedExecution(verificationContext, id, executing, result)
	cancelVerification()
	if verified && proposalSupportsLearningOutcome(completed) && e.outcomeObserver != nil {
		e.scheduleOutcome(completed)
	}
}

func (e *Engine) executionTimeoutForProposal(proposal *Proposal) time.Duration {
	if proposal != nil && proposal.Diagnosis != nil {
		switch proposal.Diagnosis.ActionType {
		case triage.ActionAgentRemediation, triage.ActionGitOpsPR:
			if e.agentExecutionTimeout > 0 {
				return e.agentExecutionTimeout
			}
		}
	}
	return e.executionTimeout
}

func (e *Engine) finishExecution(id string, executionErr error, result string) {
	if errors.Is(executionErr, ErrStalePrecondition) || errors.Is(executionErr, ErrMissingPrecondition) {
		_, _ = e.transition(id, StatusExecuting, StatusStale, func(updated *Proposal) error {
			updated.ExecutionResult = sanitizer.DefaultRedactor().SanitizeText(result)
			updated.ExecutionError = safeExecutionError(executionErr)
			return nil
		}, AuditEvent{Type: AuditEventStale, Actor: engineActor, Message: safeExecutionError(executionErr)})
		return
	}
	message := safeExecutionError(executionErr)
	_, _ = e.transition(id, StatusExecuting, StatusFailed, func(updated *Proposal) error {
		updated.ExecutionResult = sanitizer.DefaultRedactor().SanitizeText(result)
		updated.ExecutionError = message
		return nil
	}, AuditEvent{Type: AuditEventFailure, Actor: engineActor, Message: message})
}

func (e *Engine) finishVerifiedExecution(ctx context.Context, id string, proposal *Proposal, result string) (*Proposal, bool) {
	if !proposalSupportsLearningOutcome(proposal) {
		completed, _ := e.completeExecution(id, result, VerificationStatusUnverified, "")
		return completed, false
	}
	if e.verifier == nil {
		completed, _ := e.completeExecution(id, result, VerificationStatusUnavailable, "verification is unavailable")
		return completed, false
	}
	verification, err := e.verifier.Verify(ctx, proposal)
	if err != nil {
		verification = VerificationResult{Status: VerificationStatusUnavailable, Message: err.Error()}
	}
	verification = normalizeVerificationResult(verification)
	if verification.Status == VerificationStatusVerified || verification.Status == VerificationStatusUnverified {
		completed, err := e.completeExecution(id, result, verification.Status, "")
		return completed, err == nil && verification.Status == VerificationStatusVerified
	}

	message := safeVerificationError(verification.Message)
	completed, _ := e.completeExecution(id, result, verification.Status, message)
	return completed, false
}

func proposalSupportsLearningOutcome(proposal *Proposal) bool {
	if proposal == nil || proposal.Diagnosis == nil {
		return false
	}
	switch proposal.Diagnosis.ActionType {
	case triage.ActionRestartPod, triage.ActionDeleteFailedPod, triage.ActionCleanupPods,
		triage.ActionRolloutRestart, triage.ActionCordonNode, triage.ActionScaleWorkload,
		triage.ActionBumpVersion, triage.ActionUpgradeApp, triage.ActionAgentRemediation:
		return true
	case triage.ActionGitOpsPR:
		return strings.TrimSpace(proposal.Diagnosis.AgentHarness) != "" ||
			strings.TrimSpace(proposal.Diagnosis.GitOpsPatch) != ""
	default:
		return false
	}
}

func (e *Engine) scheduleOutcome(proposal *Proposal) {
	// Observers are best effort: a context-ignoring callback retains its slot
	// until it actually returns, without blocking execution workers or Close.
	select {
	case e.outcomeSlots <- struct{}{}:
	default:
		return
	}

	observer := e.outcomeObserver
	observedProposal := cloneProposal(proposal)
	timeout := e.outcomeObserverTimeout
	go func() {
		defer func() { <-e.outcomeSlots }()
		defer func() { _ = recover() }()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_ = observer.ObserveOutcome(ctx, observedProposal)
	}()
}

func (e *Engine) completeExecution(id, result string, verificationStatus VerificationStatus, verificationError string) (*Proposal, error) {
	return e.transition(id, StatusExecuting, StatusCompleted, func(updated *Proposal) error {
		updated.ExecutionResult = sanitizer.DefaultRedactor().SanitizeText(result)
		updated.ExecutionError = ""
		updated.VerificationStatus = verificationStatus
		updated.VerificationError = sanitizeAndBoundVerificationError(sanitizer.DefaultRedactor(), verificationError)
		return nil
	}, AuditEvent{Type: AuditEventExecution, Actor: engineActor, Message: "execution completed"})
}

func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		close(e.closed)
		e.workerCancel()
		e.workers.Wait()
		if e.store != nil {
			e.closeErr = e.store.Close()
		}
	})
	return e.closeErr
}

func activeProposalMatchesIssue(existing *Proposal, issue *scanner.Issue, ctrlKey, sig string) bool {
	if existing == nil || issue == nil {
		return false
	}
	if existing.IssueID == issue.ID {
		return true
	}
	if sig != "" && existing.Signature != "" && existing.Signature == sig {
		return true
	}
	if ctrlKey != "" && existing.ControllerKey == ctrlKey {
		if existing.Category == string(issue.Category) {
			return true
		}
		if (existing.Category == string(scanner.CategoryDeploymentMismatch) && issue.Category == scanner.CategoryReplicaSetStuck) ||
			(existing.Category == string(scanner.CategoryReplicaSetStuck) && issue.Category == scanner.CategoryDeploymentMismatch) {
			return true
		}
		if issue.Category == scanner.CategoryWarningEvent {
			return true
		}
	}
	return false
}

func isActiveProposalStatus(status ProposalStatus) bool {
	return status == StatusPending || status == StatusApproved || status == StatusExecuting || status == StatusSuggested
}

func isDiagnosisInvestigated(diag *triage.Diagnosis) bool {
	if diag == nil {
		return false
	}
	if strings.TrimSpace(diag.AgentHarness) != "" || strings.TrimSpace(diag.GitOpsPatch) != "" {
		return true
	}
	provider := strings.TrimSpace(diag.ProviderName)
	return provider != "" && provider != triage.RuleBasedProviderName && provider != triage.NoOpProviderName
}

func suppressionExpired(rule *SuppressionRule, now time.Time) bool {
	return rule != nil && rule.ExpiresAt != nil && !rule.ExpiresAt.IsZero() && !now.Before(rule.ExpiresAt.UTC())
}

func suppressionMatchesIssue(rule *SuppressionRule, issue *scanner.Issue, now time.Time) bool {
	if rule == nil || issue == nil || suppressionExpired(rule, now) {
		return false
	}
	sig := scanner.IssueSignature(issue)
	if rule.Signature != "" && sig != "" && rule.Signature == sig {
		return true
	}
	ctrlKey := scanner.ControllerKey(issue)
	if rule.ControllerKey != "" && ctrlKey != "" && rule.ControllerKey == ctrlKey {
		if rule.Category == "" || rule.Category == issue.Category {
			return true
		}
	}
	if rule.IssueID != "" && issue.ID != "" && rule.IssueID == issue.ID {
		return true
	}
	return false
}

func newSuppressionID() string {
	sequence := proposalIDSequence.Add(1)
	var random [8]byte
	if _, err := rand.Read(random[:]); err == nil {
		return fmt.Sprintf("sup-%d-%d-%s", time.Now().UnixNano(), sequence, hex.EncodeToString(random[:]))
	}
	return fmt.Sprintf("sup-%d-%d", time.Now().UnixNano(), sequence)
}

func proposalTargetsRequired(action triage.ActionType) bool {
	switch action {
	case triage.ActionRestartPod, triage.ActionDeleteFailedPod, triage.ActionCleanupPods,
		triage.ActionRolloutRestart, triage.ActionCordonNode, triage.ActionScaleWorkload,
		triage.ActionBumpVersion, triage.ActionUpgradeApp:
		return true
	default:
		return false
	}
}

func proposalExpired(proposal *Proposal, now time.Time) bool {
	return proposal != nil && proposal.ExpiresAt != nil && !now.Before(proposal.ExpiresAt.UTC())
}

func newProposalID() string {
	sequence := proposalIDSequence.Add(1)
	var random [8]byte
	if _, err := rand.Read(random[:]); err == nil {
		return fmt.Sprintf("prop-%d-%d-%s", time.Now().UnixNano(), sequence, hex.EncodeToString(random[:]))
	}
	return fmt.Sprintf("prop-%d-%d", time.Now().UnixNano(), sequence)
}

func cloneDiagnosis(diagnosis *triage.Diagnosis) *triage.Diagnosis {
	if diagnosis == nil {
		return nil
	}
	copy := *diagnosis
	return &copy
}

func firstReason(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	return reasons[0]
}

func safeExecutionError(err error) string {
	if err == nil {
		return ""
	}
	message := sanitizer.DefaultRedactor().SafeLogValue(err.Error())
	if len(message) > maxExecutionErrorBytes {
		message = message[:maxExecutionErrorBytes]
	}
	return message
}

func normalizeVerificationResult(result VerificationResult) VerificationResult {
	switch result.Status {
	case VerificationStatusVerified:
		result.Message = ""
	case VerificationStatusFailed:
		if strings.TrimSpace(result.Message) == "" {
			result.Message = "verification failed"
		}
	case VerificationStatusUnavailable:
		if strings.TrimSpace(result.Message) == "" {
			result.Message = "verification is unavailable"
		}
	case VerificationStatusUnverified:
		result.Message = ""
	default:
		result.Status = VerificationStatusUnavailable
		if strings.TrimSpace(result.Message) == "" {
			result.Message = "verification returned an unsupported status"
		}
	}
	return result
}

func safeVerificationError(message string) string {
	message = sanitizer.DefaultRedactor().SafeLogValue(message)
	if strings.TrimSpace(message) == "" {
		message = "verification failed"
	}
	if len(message) > maxExecutionErrorBytes {
		message = message[:maxExecutionErrorBytes]
	}
	return message
}
