package triage

import (
	"encoding/json"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
)

// SanitizedDiagnosis is the projection safe for proposals, APIs, and notifications.
type SanitizedDiagnosis struct {
	Noise            bool                      `json:"noise,omitempty"`
	IssueID          string                    `json:"issue_id"`
	Summary          string                    `json:"summary"`
	RootCause        string                    `json:"root_cause"`
	Severity         scanner.Severity          `json:"severity"`
	RemediationPlan  string                    `json:"remediation_plan"`
	ActionType       ActionType                `json:"action_type"`
	ProposedCommand  string                    `json:"proposed_command"`
	TargetImage      string                    `json:"target_image,omitempty"`
	TargetVersion    string                    `json:"target_version,omitempty"`
	TargetReplicas   *int32                    `json:"target_replicas,omitempty"`
	ConfidenceScore  float64                   `json:"confidence_score"`
	ProviderName     string                    `json:"provider_name"`
	AgentHarness     string                    `json:"agent_harness,omitempty"`
	SandboxRuntime   string                    `json:"sandbox_runtime,omitempty"`
	ProposedCommands []string                  `json:"proposed_commands,omitempty"`
	GitOpsPatch      string                    `json:"gitops_patch,omitempty"`
	TargetRepo       string                    `json:"target_repo,omitempty"`
	VerificationPlan string                    `json:"verification_plan,omitempty"`
	RollbackPlan     string                    `json:"rollback_plan,omitempty"`
	AgentJobName     string                    `json:"agent_job_name,omitempty"`
	Report           sanitizer.RedactionReport `json:"-"`
}

// Sanitized returns a redacted copy of a diagnosis without changing the source.
func (d *Diagnosis) Sanitized(secretValues ...string) *SanitizedDiagnosis {
	return d.SanitizedWithRedactor(sanitizer.RedactorForSecrets(secretValues...))
}

// SanitizedWithRedactor returns a projection using an existing redaction policy.
func (d *Diagnosis) SanitizedWithRedactor(redactor *sanitizer.Redactor) *SanitizedDiagnosis {
	if d == nil {
		return nil
	}
	if redactor == nil {
		redactor = sanitizer.DefaultRedactor()
	}
	result := &SanitizedDiagnosis{
		Noise:           d.Noise,
		Severity:        d.Severity,
		ActionType:      d.ActionType,
		TargetReplicas:  cloneInt32Pointer(d.TargetReplicas),
		ConfidenceScore: d.ConfidenceScore,
	}
	result.IssueID = sanitizeDiagnosisField(redactor, d.IssueID, "issue_id", &result.Report)
	result.Summary = sanitizeDiagnosisField(redactor, d.Summary, "summary", &result.Report)
	result.RootCause = sanitizeDiagnosisField(redactor, d.RootCause, "root_cause", &result.Report)
	result.RemediationPlan = sanitizeDiagnosisField(redactor, d.RemediationPlan, "remediation_plan", &result.Report)
	result.ProposedCommand = sanitizeDiagnosisField(redactor, d.ProposedCommand, "proposed_command", &result.Report)
	result.TargetImage = sanitizeDiagnosisField(redactor, d.TargetImage, "target_image", &result.Report)
	result.TargetVersion = sanitizeDiagnosisField(redactor, d.TargetVersion, "target_version", &result.Report)
	result.ProviderName = sanitizeDiagnosisField(redactor, d.ProviderName, "provider_name", &result.Report)
	result.AgentHarness = sanitizeDiagnosisField(redactor, d.AgentHarness, "agent_harness", &result.Report)
	result.SandboxRuntime = sanitizeDiagnosisField(redactor, d.SandboxRuntime, "sandbox_runtime", &result.Report)
	if len(d.ProposedCommands) > 0 {
		result.ProposedCommands = make([]string, len(d.ProposedCommands))
		for i, cmd := range d.ProposedCommands {
			result.ProposedCommands[i] = sanitizeDiagnosisField(redactor, cmd, "proposed_commands", &result.Report)
		}
	}
	result.GitOpsPatch = sanitizeDiagnosisField(redactor, d.GitOpsPatch, "gitops_patch", &result.Report)
	result.TargetRepo = sanitizeDiagnosisField(redactor, d.TargetRepo, "target_repo", &result.Report)
	result.VerificationPlan = sanitizeDiagnosisField(redactor, d.VerificationPlan, "verification_plan", &result.Report)
	result.RollbackPlan = sanitizeDiagnosisField(redactor, d.RollbackPlan, "rollback_plan", &result.Report)
	result.AgentJobName = sanitizeDiagnosisField(redactor, d.AgentJobName, "agent_job_name", &result.Report)
	return result
}

func sanitizeDiagnosisField(redactor *sanitizer.Redactor, value, field string, report *sanitizer.RedactionReport) string {
	sanitized, fieldReport := redactor.SanitizeStructuredTextWithReport(value)
	if fieldReport.RedactedCount > 0 {
		report.RedactedCount += fieldReport.RedactedCount
		report.Fields = appendUniqueDiagnosisField(report.Fields, field)
	}
	return sanitized
}

func appendUniqueDiagnosisField(fields []string, additions ...string) []string {
	for _, addition := range additions {
		found := false
		for _, field := range fields {
			if field == addition {
				found = true
				break
			}
		}
		if !found {
			fields = append(fields, addition)
		}
	}
	return fields
}

// MarshalJSON prevents an accidental raw diagnosis serialization from becoming a sink.
func (d Diagnosis) MarshalJSON() ([]byte, error) {
	return marshalSanitizedDiagnosis(d.SanitizedWithRedactor(sanitizer.DefaultRedactor()))
}

// MarshalJSON keeps a manually assembled sanitized projection under the
// configured process-wide policy as well.
func (d SanitizedDiagnosis) MarshalJSON() ([]byte, error) {
	return marshalSanitizedDiagnosis(d.AsDiagnosis().SanitizedWithRedactor(sanitizer.DefaultRedactor()))
}

// AsDiagnosis returns a typed copy of a sanitized diagnosis.
func (d *SanitizedDiagnosis) AsDiagnosis() *Diagnosis {
	if d == nil {
		return nil
	}
	return &Diagnosis{
		Noise:            d.Noise,
		IssueID:          d.IssueID,
		Summary:          d.Summary,
		RootCause:        d.RootCause,
		Severity:         d.Severity,
		RemediationPlan:  d.RemediationPlan,
		ActionType:       d.ActionType,
		ProposedCommand:  d.ProposedCommand,
		TargetImage:      d.TargetImage,
		TargetVersion:    d.TargetVersion,
		TargetReplicas:   cloneInt32Pointer(d.TargetReplicas),
		ConfidenceScore:  d.ConfidenceScore,
		ProviderName:     d.ProviderName,
		AgentHarness:     d.AgentHarness,
		SandboxRuntime:   d.SandboxRuntime,
		ProposedCommands: append([]string(nil), d.ProposedCommands...),
		GitOpsPatch:      d.GitOpsPatch,
		TargetRepo:       d.TargetRepo,
		VerificationPlan: d.VerificationPlan,
		RollbackPlan:     d.RollbackPlan,
		AgentJobName:     d.AgentJobName,
	}
}

func cloneInt32Pointer(value *int32) *int32 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func marshalSanitizedDiagnosis(diagnosis *SanitizedDiagnosis) ([]byte, error) {
	type diagnosisJSON SanitizedDiagnosis
	if diagnosis == nil {
		return []byte("null"), nil
	}
	wire := diagnosisJSON(*diagnosis)
	return json.Marshal(wire)
}
