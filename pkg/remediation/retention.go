package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/kubebee-com/sre/pkg/triage"
)

const completedProposalTTL = 7 * 24 * time.Hour
const staleExpiredPendingGrace = 24 * time.Hour
const auditRetentionTTL = 30 * 24 * time.Hour
const maxInactiveProposals = 10000
const maxInactiveProposalBytes = 128 << 20
const maxAuditEntries = 10000

// Only known terminal states are disposable. Unknown future states fail closed.
func terminalProposal(status ProposalStatus) bool {
	switch status {
	case StatusCompleted, StatusRejected, StatusIgnored, StatusFailed, StatusStale, StatusExpired:
		return true
	default:
		return false
	}
}

func proposalRetentionTimestamp(p *Proposal) time.Time {
	if p == nil {
		return time.Time{}
	}
	ref := p.UpdatedAt
	if p.Status == StatusExpired && p.ExpiresAt != nil && !p.ExpiresAt.IsZero() {
		exp := p.ExpiresAt.UTC()
		if ref.IsZero() || exp.Before(ref) {
			ref = exp
		}
	}
	return ref
}

func isStaleExpiredPending(p *Proposal, now time.Time) bool {
	if p == nil || (p.Status != StatusPending && p.Status != StatusApproved && p.Status != StatusSuggested) {
		return false
	}
	if p.ExpiresAt == nil || p.ExpiresAt.IsZero() {
		return false
	}
	exp := p.ExpiresAt.UTC()
	return !exp.After(now) && now.Sub(exp) >= staleExpiredPendingGrace
}

// retentionState never mutates the input or its audit trail. Byte/count budgets
// cover inactive proposal payloads, not active approvals or security audit data.
func retentionState(state proposalState, now time.Time) (proposalState, int, error) {
	type candidate struct {
		proposal *Proposal
		refTime  time.Time
		estSize  int
	}
	inactive := make([]candidate, 0)
	drop := make(map[string]bool)
	transitioned := make(map[string]*Proposal)
	newAudit := make([]AuditEvent, 0)
	estBytes := 0
	for _, p := range state.Proposals {
		effective := p
		if isStaleExpiredPending(p, now) {
			cloned := cloneProposal(p)
			prevStatus := cloned.Status
			cloned.Status = StatusExpired
			cloned.Revision++
			cloned.UpdatedAt = cloned.ExpiresAt.UTC()
			cloned.ExecutionError = safeExecutionError(ErrProposalExpired)
			transitioned[cloned.ID] = cloned
			newAudit = append(newAudit, normalizeAuditEvent(
				AuditEvent{Type: AuditEventExpire, Actor: engineActor, Message: safeExecutionError(ErrProposalExpired), At: now},
				cloned, prevStatus, StatusExpired,
			))
			effective = cloned
		}
		refTime := proposalRetentionTimestamp(effective)
		if !terminalProposal(effective.Status) || isOpenAutoPRProposal(effective) || refTime.IsZero() || refTime.After(now) {
			continue
		}
		if now.Sub(refTime) >= completedProposalTTL {
			drop[effective.ID] = true
			continue
		}
		estSize := estimateProposalMaxBytes(effective)
		inactive = append(inactive, candidate{proposal: effective, refTime: refTime, estSize: estSize})
		estBytes += estSize
	}
	if len(inactive) > maxInactiveProposals || estBytes > maxInactiveProposalBytes {
		sort.Slice(inactive, func(i, j int) bool {
			a, b := inactive[i], inactive[j]
			if a.refTime.Equal(b.refTime) {
				return a.proposal.ID < b.proposal.ID
			}
			return a.refTime.Before(b.refTime)
		})
		remaining := len(inactive)
		keepStart := 0
		for keepStart < len(inactive) && remaining > maxInactiveProposals {
			item := inactive[keepStart]
			drop[item.proposal.ID] = true
			remaining--
			estBytes -= item.estSize
			keepStart++
		}
		if estBytes > maxInactiveProposalBytes {
			exactBytes := 0
			exactSizes := make([]int, len(inactive))
			for i := keepStart; i < len(inactive); i++ {
				data, err := json.MarshalIndent(inactive[i].proposal, "    ", "  ")
				if err != nil {
					return state, 0, fmt.Errorf("measure inactive proposal: %w", err)
				}
				size := len(data) + 8
				exactSizes[i] = size
				exactBytes += size
			}
			for i := keepStart; i < len(inactive); i++ {
				if exactBytes <= maxInactiveProposalBytes {
					break
				}
				drop[inactive[i].proposal.ID] = true
				exactBytes -= exactSizes[i]
			}
		}
	}
	// Prune expired suppression rules while keeping permanent (ExpiresAt == nil) or active rules.
	suppressionsPruned := 0
	keptSuppressions := state.Suppressions
	if len(state.Suppressions) > 0 {
		filteredSup := make([]*SuppressionRule, 0, len(state.Suppressions))
		for _, rule := range state.Suppressions {
			if rule != nil && rule.ExpiresAt != nil && !rule.ExpiresAt.IsZero() && !rule.ExpiresAt.After(now) {
				suppressionsPruned++
				continue
			}
			filteredSup = append(filteredSup, rule)
		}
		if suppressionsPruned > 0 {
			keptSuppressions = filteredSup
		}
	}
	// Separate, longer security audit retention policy (30d / 10k cap) prevents
	// unbounded PVC growth without shortening the 7d operational proposal window.
	auditPruned := 0
	combinedAudit := state.Audit
	if len(newAudit) > 0 {
		combinedAudit = make([]AuditEvent, 0, len(state.Audit)+len(newAudit))
		combinedAudit = append(combinedAudit, state.Audit...)
		combinedAudit = append(combinedAudit, newAudit...)
	}
	keptAudit := combinedAudit
	if len(combinedAudit) > 0 {
		filtered := make([]AuditEvent, 0, len(combinedAudit))
		for _, ev := range combinedAudit {
			if !ev.At.IsZero() && !ev.At.After(now) && now.Sub(ev.At) >= auditRetentionTTL {
				auditPruned++
				continue
			}
			filtered = append(filtered, ev)
		}
		if len(filtered) > maxAuditEntries {
			excess := len(filtered) - maxAuditEntries
			auditPruned += excess
			filtered = filtered[excess:]
		}
		keptAudit = filtered
	}
	if len(drop) == 0 && len(transitioned) == 0 && auditPruned == 0 && suppressionsPruned == 0 {
		return state, 0, nil
	}
	result := state
	if len(drop) > 0 || len(transitioned) > 0 {
		result.Proposals = make([]*Proposal, 0, len(state.Proposals)-len(drop))
		for _, p := range state.Proposals {
			if drop[p.ID] {
				continue
			}
			if updated, ok := transitioned[p.ID]; ok {
				result.Proposals = append(result.Proposals, updated)
			} else {
				result.Proposals = append(result.Proposals, p)
			}
		}
	}
	result.Audit = keptAudit
	result.Suppressions = keptSuppressions
	transitionedOnly := 0
	for id := range transitioned {
		if !drop[id] {
			transitionedOnly++
		}
	}
	return result, len(drop) + transitionedOnly + auditPruned + suppressionsPruned, nil
}

func estimateProposalMaxBytes(p *Proposal) int {
	if p == nil {
		return 0
	}
	strBytes := len(p.ID) + len(p.IssueID) + len(p.CreatedBy) + len(p.Namespace) + len(p.Kind) + len(p.Name) +
		len(p.Category) + len(p.Group) + len(p.ControllerKey) + len(p.Signature) +
		len(p.TargetUID) + len(p.TargetResourceVersion) + len(p.Status) +
		len(p.UserGuidance) + len(p.SuggestedBy) + len(p.SuppressionRuleID) + len(p.IgnoredBy) + len(p.IgnoreReason) +
		len(p.ApprovedBy) + len(p.RejectedBy) + len(p.RejectionReason) +
		len(p.ExecutionResult) + len(p.ExecutionError) + len(p.VerificationStatus) + len(p.VerificationError)
	if p.Diagnosis != nil {
		strBytes += estimateDiagnosisMaxBytes(p.Diagnosis)
	}
	for _, rev := range p.Revisions {
		strBytes += len(rev.UserGuidance) + len(rev.SuggestedBy) + len(rev.RejectedBy) + len(rev.RejectionReason) + 256
		if rev.Diagnosis != nil {
			strBytes += estimateDiagnosisMaxBytes(rev.Diagnosis) + 256
		}
	}
	return 2048 + strBytes*2
}

func estimateDiagnosisMaxBytes(d *triage.Diagnosis) int {
	if d == nil {
		return 0
	}
	strBytes := len(d.IssueID) + len(d.Summary) + len(d.RootCause) + len(d.Severity) +
		len(d.RemediationPlan) + len(d.ActionType) + len(d.ProposedCommand) +
		len(d.TargetImage) + len(d.TargetVersion) + len(d.ProviderName) +
		len(d.AgentHarness) + len(d.SandboxRuntime) + len(d.GitOpsPatch) +
		len(d.VerificationPlan) + len(d.RollbackPlan) + len(d.AgentJobName)
	for _, cmd := range d.ProposedCommands {
		strBytes += len(cmd) + 12
	}
	return strBytes
}

func (s *FileProposalStore) pruneOldProposalsLocked() error {
	state, count, err := retentionState(s.state, time.Now().UTC())
	if err != nil || count == 0 {
		return err
	}
	if err := s.writeStateLocked(state); err != nil {
		return err
	}
	s.state = state
	return nil
}

// PruneRetention performs an atomic sweep even when no new proposals are written.
func (s *FileProposalStore) PruneRetention(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrStoreClosed
	}
	state, count, err := retentionState(s.state, now)
	if err != nil || count == 0 {
		return count, err
	}
	if err := s.writeStateLocked(state); err != nil {
		return 0, err
	}
	s.state = state
	return count, nil
}

// RunRetention belongs to the application's lifecycle. The caller starts it with
// a cancellation context and must observe errors; no constructor leaks a worker.
func (s *FileProposalStore) RunRetention(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return fmt.Errorf("retention interval must be positive")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := s.PruneRetention(time.Now().UTC()); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
