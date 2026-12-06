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
	PRURL                 string                      `json:"pr_url,omitempty"`
	PRNumber              int                         `json:"pr_number,omitempty"`
	PRBranch              string                      `json:"pr_branch,omitempty"`
	PRRepo                string                      `json:"pr_repo,omitempty"`
	PRState               string                      `json:"pr_state,omitempty"`
	PRDraft               bool                        `json:"pr_draft,omitempty"`
	PRClosedAt            *time.Time                  `json:"pr_closed_at,omitempty"`
	NotifiedAt            *time.Time                  `json:"notified_at,omitempty"`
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
		ID:                    redactor.SanitizeStructuredText(p.ID),
		IssueID:               redactor.SanitizeStructuredText(p.IssueID),
		CreatedBy:             redactor.SanitizeStructuredText(p.CreatedBy),
		CreatedAt:             p.CreatedAt,
		UpdatedAt:             p.UpdatedAt,
		Namespace:             redactor.SanitizeStructuredText(p.Namespace),
		Kind:                  redactor.SanitizeStructuredText(p.Kind),
		Name:                  redactor.SanitizeStructuredText(p.Name),
		Category:              redactor.SanitizeStructuredText(p.Category),
		Group:                 redactor.SanitizeStructuredText(p.Group),
		ControllerKey:         redactor.SanitizeStructuredText(p.ControllerKey),
		Signature:             redactor.SanitizeStructuredText(p.Signature),
		TargetUID:             redactor.SanitizeStructuredText(p.TargetUID),
		TargetResourceVersion: redactor.SanitizeStructuredText(p.TargetResourceVersion),
		Revision:              p.Revision,
		SolutionRevision:      p.SolutionRevision,
		InvestigationComplete: p.InvestigationComplete,
		ExpiresAt:             p.ExpiresAt,
		Status:                p.Status,
		UserGuidance:          redactor.SanitizeStructuredText(p.UserGuidance),
		SuggestedBy:           redactor.SanitizeStructuredText(p.SuggestedBy),
		SuggestedAt:           p.SuggestedAt,
		SuppressionRuleID:     redactor.SanitizeStructuredText(p.SuppressionRuleID),
		IgnoredBy:             redactor.SanitizeStructuredText(p.IgnoredBy),
		IgnoredAt:             p.IgnoredAt,
		IgnoreReason:          redactor.SanitizeStructuredText(p.IgnoreReason),
		IgnoreExpiresAt:       p.IgnoreExpiresAt,
		ApprovedBy:            redactor.SanitizeStructuredText(p.ApprovedBy),
		ApprovedAt:            p.ApprovedAt,
		RejectedBy:            redactor.SanitizeStructuredText(p.RejectedBy),
		RejectedAt:            p.RejectedAt,
		RejectionReason:       redactor.SanitizeStructuredText(p.RejectionReason),
		ExecutionResult:       redactor.SanitizeStructuredText(p.ExecutionResult),
		ExecutionError:        redactor.SanitizeStructuredText(p.ExecutionError),
		PRURL:                 redactor.SanitizeURL(p.PRURL),
		PRNumber:              p.PRNumber,
		PRBranch:              redactor.SanitizeStructuredText(p.PRBranch),
		PRRepo:                redactor.SanitizeStructuredText(p.PRRepo),
		PRState:               redactor.SanitizeStructuredText(p.PRState),
		PRDraft:               p.PRDraft,
		PRClosedAt:            p.PRClosedAt,
		NotifiedAt:            p.NotifiedAt,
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
				UserGuidance:     redactor.SanitizeStructuredText(rev.UserGuidance),
				SuggestedBy:      redactor.SanitizeStructuredText(rev.SuggestedBy),
				RejectedBy:       redactor.SanitizeStructuredText(rev.RejectedBy),
				RejectionReason:  redactor.SanitizeStructuredText(rev.RejectionReason),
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
	copy.ID = redactor.SanitizeStructuredText(copy.ID)
	copy.IssueID = redactor.SanitizeStructuredText(copy.IssueID)
	copy.CreatedBy = redactor.SanitizeStructuredText(copy.CreatedBy)
	copy.Namespace = redactor.SanitizeStructuredText(copy.Namespace)
	copy.Kind = redactor.SanitizeStructuredText(copy.Kind)
	copy.Name = redactor.SanitizeStructuredText(copy.Name)
	copy.Category = redactor.SanitizeStructuredText(copy.Category)
	copy.Group = redactor.SanitizeStructuredText(copy.Group)
	copy.ControllerKey = redactor.SanitizeStructuredText(copy.ControllerKey)
	copy.Signature = redactor.SanitizeStructuredText(copy.Signature)
	copy.TargetUID = redactor.SanitizeStructuredText(copy.TargetUID)
	copy.TargetResourceVersion = redactor.SanitizeStructuredText(copy.TargetResourceVersion)
	copy.UserGuidance = redactor.SanitizeStructuredText(copy.UserGuidance)
	copy.SuggestedBy = redactor.SanitizeStructuredText(copy.SuggestedBy)
	copy.SuppressionRuleID = redactor.SanitizeStructuredText(copy.SuppressionRuleID)
	copy.IgnoredBy = redactor.SanitizeStructuredText(copy.IgnoredBy)
	copy.IgnoreReason = redactor.SanitizeStructuredText(copy.IgnoreReason)
	copy.ApprovedBy = redactor.SanitizeStructuredText(copy.ApprovedBy)
	copy.RejectedBy = redactor.SanitizeStructuredText(copy.RejectedBy)
	copy.RejectionReason = redactor.SanitizeStructuredText(copy.RejectionReason)
	copy.ExecutionResult = redactor.SanitizeStructuredText(copy.ExecutionResult)
	copy.ExecutionError = redactor.SanitizeStructuredText(copy.ExecutionError)
	copy.PRURL = redactor.SanitizeURL(copy.PRURL)
	copy.PRBranch = redactor.SanitizeStructuredText(copy.PRBranch)
	copy.PRRepo = redactor.SanitizeStructuredText(copy.PRRepo)
	copy.PRState = redactor.SanitizeStructuredText(copy.PRState)
	copy.VerificationError = sanitizeAndBoundVerificationError(redactor, copy.VerificationError)
	if copy.Diagnosis != nil {
		copy.Diagnosis = copy.Diagnosis.AsDiagnosis().SanitizedWithRedactor(redactor)
	}
	if len(copy.Revisions) > 0 {
		revs := make([]SanitizedProposalRevision, len(copy.Revisions))
		for i, rev := range copy.Revisions {
			rev.UserGuidance = redactor.SanitizeStructuredText(rev.UserGuidance)
			rev.SuggestedBy = redactor.SanitizeStructuredText(rev.SuggestedBy)
			rev.RejectedBy = redactor.SanitizeStructuredText(rev.RejectedBy)
			rev.RejectionReason = redactor.SanitizeStructuredText(rev.RejectionReason)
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
	message = redactor.SanitizeStructuredText(message)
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
