package remediation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

func TestProposalJSONSerializationRedactsDiagnosisAndExecutionFields(t *testing.T) {
	proposal := &Proposal{
		ID:     "proposal-1",
		Status: StatusFailed,
		Diagnosis: &triage.Diagnosis{
			Summary:         "password=diagnosis-secret",
			RootCause:       "api_key=diagnosis-key",
			Severity:        scanner.SeverityHigh,
			RemediationPlan: "secret=diagnosis-plan",
			ActionType:      triage.ActionManual,
			ProposedCommand: "kubectl get pods --token=diagnosis-token",
		},
		ExecutionResult: "password=execution-secret",
		ExecutionError:  "api_key=execution-key",
		UserGuidance:    "token=guidance-secret",
		IgnoreReason:    "secret=ignore-secret",
		Revisions: []ProposalRevision{
			{
				SolutionRevision: 1,
				UserGuidance:     "password=rev-guidance-secret",
				RejectionReason:  "api_key=rev-reject-secret",
				Diagnosis: &triage.Diagnosis{
					Summary:         "summary",
					RootCause:       "secret=rev-diagnosis-secret",
					Severity:        scanner.SeverityHigh,
					RemediationPlan: "plan",
					ActionType:      triage.ActionManual,
					ProposedCommand: "kubectl get pods --token=rev-cmd-token",
				},
			},
		},
	}

	encoded, err := json.Marshal(proposal)
	if err != nil {
		t.Fatalf("json.Marshal(proposal) error = %v", err)
	}
	serialized := string(encoded)
	for _, raw := range []string{
		"diagnosis-secret", "diagnosis-key", "diagnosis-plan", "diagnosis-token",
		"execution-secret", "execution-key", "guidance-secret", "ignore-secret",
		"rev-guidance-secret", "rev-reject-secret", "rev-diagnosis-secret", "rev-cmd-token",
	} {
		if strings.Contains(serialized, raw) {
			t.Errorf("proposal JSON leaked %q: %s", raw, serialized)
		}
	}
}

func TestProposalJSONAndSanitizedRedactStructuredEnvBlocks(t *testing.T) {
	jsonEnv := `{"env":[{"name":"DB_PASSWORD","value":"struct-secret-1111"},{"name":"APP_ENV","value":"prod"}]}`
	yamlEnv := "- name: API_TOKEN\n  value: yaml-secret-2222\n- name: REGION\n  value: us-east-1\n"

	proposal := &Proposal{
		ID:                "prop-env",
		Status:            StatusFailed,
		ExecutionResult:   "container env: " + jsonEnv,
		ExecutionError:    yamlEnv,
		VerificationError: jsonEnv,
		UserGuidance:      jsonEnv,
		Revisions: []ProposalRevision{
			{
				SolutionRevision: 1,
				UserGuidance:     yamlEnv,
			},
		},
	}

	sanitized := proposal.Sanitized()
	for _, field := range []string{
		sanitized.ExecutionResult,
		sanitized.ExecutionError,
		sanitized.VerificationError,
		sanitized.UserGuidance,
		sanitized.Revisions[0].UserGuidance,
	} {
		for _, secret := range []string{"struct-secret-1111", "yaml-secret-2222"} {
			if strings.Contains(field, secret) {
				t.Fatalf("Sanitized() leaked %q in %q", secret, field)
			}
		}
	}
	if !strings.Contains(sanitized.ExecutionResult, "prod") {
		t.Fatalf("Sanitized() dropped non-secret env value in %q", sanitized.ExecutionResult)
	}

	encoded, err := json.Marshal(proposal)
	if err != nil {
		t.Fatalf("json.Marshal(proposal) error = %v", err)
	}
	if strings.Contains(string(encoded), "struct-secret-1111") || strings.Contains(string(encoded), "yaml-secret-2222") {
		t.Fatalf("json.Marshal(proposal) leaked structured env secret: %s", string(encoded))
	}

	manual := SanitizedProposal{
		ID:                "prop-manual",
		ExecutionResult:   jsonEnv,
		ExecutionError:    yamlEnv,
		VerificationError: jsonEnv,
	}
	manualJSON, err := json.Marshal(manual)
	if err != nil {
		t.Fatalf("json.Marshal(SanitizedProposal) error = %v", err)
	}
	if strings.Contains(string(manualJSON), "struct-secret-1111") || strings.Contains(string(manualJSON), "yaml-secret-2222") {
		t.Fatalf("json.Marshal(SanitizedProposal) leaked structured env secret: %s", string(manualJSON))
	}
}
