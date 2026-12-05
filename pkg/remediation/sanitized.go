package remediation

import (
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/triage"
)

// SanitizedProposalRevision is the redacted projection of a prior proposal revision.
type SanitizedProposalRevision struct {
	SolutionRevision int                        `json:"solution_revision"`
	Diagnosis        *triage.SanitizedDiagnosis `json:"diagnosis"`
	UserGuidance     string                     `json:"user_guidance,omitempty"`
	SuggestedBy      string                     `json:"suggested_by,omitempty"`
	RejectedBy       string                     `json:"rejected_by,omitempty"`
	RejectionReason  string                     `json:"rejection_reason,omitempty"`
	RecordedAt       time.Time                  `json:"recorded_at"`
}

// SanitizedProposal is the projection safe for APIs and external notifications.
type SanitizedProposal struct {
	ID                    string                      `json:"id"`
	IssueID               string                      `json:"issue_id"`
	CreatedBy             string                      `json:"created_by"`
	CreatedAt             time.Time                   `json:"created_at"`
	UpdatedAt             time.Time                   `json:"updated_at"`
	Namespace             string                      `json:"namespace"`
	Kind                  string                      `json:"kind"`
	Name                  string                      `json:"name"`
	Category              string                      `json:"category,omitempty"`
	Group                 string                      `json:"group,omitempty"`
	ControllerKey         string                      `json:"controller_key,omitempty"`
	Signature             string                      `json:"signature,omitempty"`
	TargetUID             string                      `json:"target_uid,omitempty"`
	TargetResourceVersion string                      `json:"target_resource_version,omitempty"`
	Revision              uint64                      `json:"revision"`
	SolutionRevision      int                         `json:"solution_revision,omitempty"`
	InvestigationComplete bool                        `json:"investigation_complete,omitempty"`
	ExpiresAt             *time.Time                  `json:"expires_at,omitempty"`
	Diagnosis             *triage.SanitizedDiagnosis  `json:"diagnosis"`
	Status                ProposalStatus              `json:"status"`
	UserGuidance          string                      `json:"user_guidance,omitempty"`
	SuggestedBy           string                      `json:"suggested_by,omitempty"`
	SuggestedAt           *time.Time                  `json:"suggested_at,omitempty"`
	Revisions             []SanitizedProposalRevision `json:"revisions,omitempty"`
	SuppressionRuleID     string                      `json:"suppression_rule_id,omitempty"`
	IgnoredBy             string                      `json:"ignored_by,omitempty"`
	IgnoredAt             *time.Time                  `json:"ignored_at,omitempty"`
	IgnoreReason          string                      `json:"ignore_reason,omitempty"`
	IgnoreExpiresAt       *time.Time                  `json:"ignore_expires_at,omitempty"`
	ApprovedBy            string                      `json:"approved_by,omitempty"`
	ApprovedAt            *time.Time                  `json:"approved_at,omitempty"`
	RejectedBy            string                      `json:"rejected_by,omitempty"`
	RejectedAt            *time.Time                  `json:"rejected_at,omitempty"`
	RejectionReason       string                      `json:"rejection_reason,omitempty"`
	ExecutionResult       string                      `json:"execution_result,omitempty"`
	ExecutionError        string                      `json:"execution_error,omitempty"`
	VerificationStatus    VerificationStatus          `json:"verification_status,omitempty"`
	VerificationError     string                      `json:"verification_error,omitempty"`
}

// Sanitized returns a redacted proposal copy without changing the source.
func (p *Proposal) Sanitized(secretValues ...string) *SanitizedProposal {
	return p.SanitizedWithRedactor(sanitizer.RedactorForSecrets(secretValues...))
}

// SanitizedWithRedactor returns a projection using an existing redaction policy.
func (p *Proposal) SanitizedWithRedactor(redactor *sanitizer.Redactor) *SanitizedProposal {
	if p == nil {
		return nil
	}
	if redactor == nil {
		redactor = sanitizer.DefaultRedactor()
	}
	result := &SanitizedProposal{
		ID:                    redactor.SanitizeText(p.ID),
		IssueID:               redactor.SanitizeText(p.IssueID),
		CreatedBy:             redactor.SanitizeText(p.CreatedBy),
		CreatedAt:             p.CreatedAt,
		UpdatedAt:             p.UpdatedAt,
		Namespace:             redactor.SanitizeText(p.Namespace),
		Kind:                  redactor.SanitizeText(p.Kind),
		Name:                  redactor.SanitizeText(p.Name),
		Category:              redactor.SanitizeText(p.Category),
		Group:                 redactor.SanitizeText(p.Group),
		ControllerKey:         redactor.SanitizeText(p.ControllerKey),
		Signature:             redactor.SanitizeText(p.Signature),
		TargetUID:             redactor.SanitizeText(p.TargetUID),
		TargetResourceVersion: redactor.SanitizeText(p.TargetResourceVersion),
		Revision:              p.Revision,
		SolutionRevision:      p.SolutionRevision,
		InvestigationComplete: p.InvestigationComplete,
		ExpiresAt:             p.ExpiresAt,
		Status:                p.Status,
		UserGuidance:          redactor.SanitizeText(p.UserGuidance),
		SuggestedBy:           redactor.SanitizeText(p.SuggestedBy),
		SuggestedAt:           p.SuggestedAt,
		SuppressionRuleID:     redactor.SanitizeText(p.SuppressionRuleID),
		IgnoredBy:             redactor.SanitizeText(p.IgnoredBy),
		IgnoredAt:             p.IgnoredAt,
		IgnoreReason:          redactor.SanitizeText(p.IgnoreReason),
		IgnoreExpiresAt:       p.IgnoreExpiresAt,
		ApprovedBy:            redactor.SanitizeText(p.ApprovedBy),
		ApprovedAt:            p.ApprovedAt,
		RejectedBy:            redactor.SanitizeText(p.RejectedBy),
		RejectedAt:            p.RejectedAt,
		RejectionReason:       redactor.SanitizeText(p.RejectionReason),
		ExecutionResult:       redactor.SanitizeText(p.ExecutionResult),
		ExecutionError:        redactor.SanitizeText(p.ExecutionError),
		VerificationStatus:    p.VerificationStatus,
		VerificationError:     sanitizeAndBoundVerificationError(redactor, p.VerificationError),
	}
	if p.Diagnosis != nil {
		result.Diagnosis = p.Diagnosis.SanitizedWithRedactor(redactor)
	}
	if len(p.Revisions) > 0 {
		result.Revisions = make([]SanitizedProposalRevision, len(p.Revisions))
		for i, rev := range p.Revisions {
			srev := SanitizedProposalRevision{
				SolutionRevision: rev.SolutionRevision,
				UserGuidance:     redactor.SanitizeText(rev.UserGuidance),
				SuggestedBy:      redactor.SanitizeText(rev.SuggestedBy),
				RejectedBy:       redactor.SanitizeText(rev.RejectedBy),
				RejectionReason:  redactor.SanitizeText(rev.RejectionReason),
				RecordedAt:       rev.RecordedAt,
			}
			if rev.Diagnosis != nil {
				srev.Diagnosis = rev.Diagnosis.SanitizedWithRedactor(redactor)
			}
			result.Revisions[i] = srev
		}
	}
	return result
}

// MarshalJSON prevents an accidental raw proposal serialization from becoming a sink.
func (p Proposal) MarshalJSON() ([]byte, error) {
	return marshalSanitizedProposal((&p).SanitizedWithRedactor(sanitizer.DefaultRedactor()))
}

// MarshalJSON keeps a manually assembled sanitized projection under the
// configured process-wide policy as well.
func (p SanitizedProposal) MarshalJSON() ([]byte, error) {
	redactor := sanitizer.DefaultRedactor()
	copy := p
	copy.ID = redactor.SanitizeText(copy.ID)
	copy.IssueID = redactor.SanitizeText(copy.IssueID)
	copy.CreatedBy = redactor.SanitizeText(copy.CreatedBy)
	copy.Namespace = redactor.SanitizeText(copy.Namespace)
	copy.Kind = redactor.SanitizeText(copy.Kind)
	copy.Name = redactor.SanitizeText(copy.Name)
	copy.Category = redactor.SanitizeText(copy.Category)
	copy.Group = redactor.SanitizeText(copy.Group)
	copy.ControllerKey = redactor.SanitizeText(copy.ControllerKey)
	copy.Signature = redactor.SanitizeText(copy.Signature)
	copy.TargetUID = redactor.SanitizeText(copy.TargetUID)
	copy.TargetResourceVersion = redactor.SanitizeText(copy.TargetResourceVersion)
	copy.UserGuidance = redactor.SanitizeText(copy.UserGuidance)
	copy.SuggestedBy = redactor.SanitizeText(copy.SuggestedBy)
	copy.SuppressionRuleID = redactor.SanitizeText(copy.SuppressionRuleID)
	copy.IgnoredBy = redactor.SanitizeText(copy.IgnoredBy)
	copy.IgnoreReason = redactor.SanitizeText(copy.IgnoreReason)
	copy.ApprovedBy = redactor.SanitizeText(copy.ApprovedBy)
	copy.RejectedBy = redactor.SanitizeText(copy.RejectedBy)
	copy.RejectionReason = redactor.SanitizeText(copy.RejectionReason)
	copy.ExecutionResult = redactor.SanitizeText(copy.ExecutionResult)
	copy.ExecutionError = redactor.SanitizeText(copy.ExecutionError)
	copy.VerificationError = sanitizeAndBoundVerificationError(redactor, copy.VerificationError)
	if copy.Diagnosis != nil {
		copy.Diagnosis = copy.Diagnosis.AsDiagnosis().SanitizedWithRedactor(redactor)
	}
	if len(copy.Revisions) > 0 {
		revs := make([]SanitizedProposalRevision, len(copy.Revisions))
		for i, rev := range copy.Revisions {
			rev.UserGuidance = redactor.SanitizeText(rev.UserGuidance)
			rev.SuggestedBy = redactor.SanitizeText(rev.SuggestedBy)
			rev.RejectedBy = redactor.SanitizeText(rev.RejectedBy)
			rev.RejectionReason = redactor.SanitizeText(rev.RejectionReason)
			if rev.Diagnosis != nil {
				rev.Diagnosis = rev.Diagnosis.AsDiagnosis().SanitizedWithRedactor(redactor)
			}
			revs[i] = rev
		}
		copy.Revisions = revs
	}
	return marshalSanitizedProposal(&copy)
}

func sanitizeAndBoundVerificationError(redactor *sanitizer.Redactor, message string) string {
	if redactor == nil {
		redactor = sanitizer.DefaultRedactor()
	}
	message = redactor.SanitizeText(message)
	if len(message) <= maxExecutionErrorBytes {
		return message
	}
	message = message[:maxExecutionErrorBytes]
	for !utf8.ValidString(message) {
		message = message[:len(message)-1]
	}
	return message
}

func marshalSanitizedProposal(proposal *SanitizedProposal) ([]byte, error) {
	type proposalJSON SanitizedProposal
	if proposal == nil {
		return []byte("null"), nil
	}
	wire := proposalJSON(*proposal)
	return json.Marshal(wire)
}
