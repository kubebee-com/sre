package triage

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
)

func TestRuleBasedTriage(t *testing.T) {
	provider := NewRuleBasedProvider()
	if provider.Name() != "Rule-Based SRE Engine" {
		t.Fatalf("unexpected provider name: %s", provider.Name())
	}

	tests := []struct {
		category       scanner.IssueCategory
		expectedAction ActionType
	}{
		{scanner.CategoryCrashLoop, ActionRestartPod},
		{scanner.CategoryOOMKilled, ActionGitOpsPR},
		{scanner.CategoryImagePull, ActionManual},
		{scanner.CategoryHighRestarts, ActionManual},
		{scanner.CategoryNodePressure, ActionCordonNode},
		{scanner.CategoryPVCPending, ActionManual},
		{scanner.CategoryServiceNoEndpoint, ActionManual},
	}

	for _, tc := range tests {
		t.Run(string(tc.category), func(t *testing.T) {
			now := time.Now()
			issue := &scanner.Issue{
				ID:            "test-" + string(tc.category),
				Namespace:     "default",
				Kind:          "Pod",
				Name:          "test-pod",
				Severity:      scanner.SeverityHigh,
				Category:      tc.category,
				Summary:       "Issue summary for " + string(tc.category),
				FirstObserved: now,
				LastObserved:  now,
			}

			diag, err := provider.Diagnose(context.Background(), issue)
			if err != nil {
				t.Fatalf("diagnose failed: %v", err)
			}
			if diag.ActionType != tc.expectedAction {
				t.Errorf("expected action %s, got %s", tc.expectedAction, diag.ActionType)
			}
		})
	}
}

func TestValidateDiagnosisKubectlLeadingNamespaceAndFlags(t *testing.T) {
	allowed := []struct {
		name    string
		action  ActionType
		command string
	}{
		{
			name:    "leading -n before get with selector",
			action:  ActionManual,
			command: "kubectl -n sre-fixtures get pods -l app=fixture-noise",
		},
		{
			name:    "leading --namespace= before rollout restart",
			action:  ActionRolloutRestart,
			command: "kubectl --namespace=foo rollout restart deployment/bar",
		},
		{
			name:    "leading --namespace before delete pod",
			action:  ActionRestartPod,
			command: "kubectl --namespace prod delete pod api-0",
		},
		{
			name:    "namespace between delete and resource",
			action:  ActionRestartPod,
			command: "kubectl delete -n prod pods api-0",
		},
		{
			name:    "leading -n before scale with replicas",
			action:  ActionScaleWorkload,
			command: "kubectl -n apps scale deployment/web --replicas=2",
		},
		{
			name:    "leading -A before get events",
			action:  ActionManual,
			command: "kubectl -A get events --sort-by=.lastTimestamp",
		},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			diag := &Diagnosis{
				IssueID:         "iss-kubectl-1",
				Summary:         "Fixture summary",
				RootCause:       "Fixture root cause",
				Severity:        scanner.SeverityHigh,
				RemediationPlan: "Fixture remediation plan",
				ActionType:      tc.action,
				ProposedCommand: tc.command,
				ConfidenceScore: 0.9,
			}
			if tc.action == ActionScaleWorkload {
				r := int32(2)
				diag.TargetReplicas = &r
			}
			if err := ValidateDiagnosis(diag, "iss-kubectl-1"); err != nil {
				t.Fatalf("ValidateDiagnosis(%q) unexpected error: %v", tc.command, err)
			}
		})
	}

	rejected := []struct {
		name    string
		action  ActionType
		command string
	}{
		{
			name:    "unknown leading flag before verb",
			action:  ActionManual,
			command: "kubectl --kubeconfig=custom get pods",
		},
		{
			name:    "token leading flag before verb",
			action:  ActionManual,
			command: "kubectl --token=secret get pods",
		},
		{
			name:    "unsafe leading namespace token",
			action:  ActionManual,
			command: "kubectl -n ../kube-system get pods",
		},
		{
			name:    "missing leading namespace value",
			action:  ActionManual,
			command: "kubectl -n -get pods",
		},
		{
			name:    "empty leading namespace equals value",
			action:  ActionManual,
			command: "kubectl --namespace= get pods",
		},
		{
			name:    "missing verb after namespace",
			action:  ActionManual,
			command: "kubectl -n sre-fixtures",
		},
		{
			name:    "non-pod delete with leading namespace",
			action:  ActionRestartPod,
			command: "kubectl -n prod delete deployment web",
		},
		{
			name:    "all-namespaces disallowed on delete",
			action:  ActionRestartPod,
			command: "kubectl -A delete pod web-0",
		},
		{
			name:    "selector disallowed on non-readonly delete",
			action:  ActionRestartPod,
			command: "kubectl -n prod delete pod -l app=web",
		},
	}

	for _, tc := range rejected {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			diag := &Diagnosis{
				IssueID:         "iss-kubectl-1",
				Summary:         "Fixture summary",
				RootCause:       "Fixture root cause",
				Severity:        scanner.SeverityHigh,
				RemediationPlan: "Fixture remediation plan",
				ActionType:      tc.action,
				ProposedCommand: tc.command,
				ConfidenceScore: 0.9,
			}
			if err := ValidateDiagnosis(diag, "iss-kubectl-1"); err == nil {
				t.Fatalf("ValidateDiagnosis(%q) unexpectedly accepted unsafe/invalid command", tc.command)
			}
		})
	}
}

func TestValidateDiagnosisManualCommentNotes(t *testing.T) {
	allowed := []struct {
		name    string
		action  ActionType
		command string
	}{
		{
			name:    "single quotes in manual note",
			action:  ActionManual,
			command: "# Check deployment 'fixture-app' env 'FIXTURE_HEALTHY' before scaling",
		},
		{
			name:    "double quotes ampersand and comparison in manual note",
			action:  ActionManual,
			command: "# Verify ConfigMap \"app-config\" (memory > 256Mi & cpu >= 100m) manually",
		},
		{
			name:    "multiline comment notes all prefixed with hash",
			action:  ActionManual,
			command: "# Step 1: inspect deployment 'fixture-app'\n# Step 2: update \"FIXTURE_HEALTHY\" via GitOps PR",
		},
		{
			name:    "multiline comment notes with blank line separator",
			action:  ActionGitOpsPR,
			command: "# Check values.yaml\n\n# Bump replicas >= 2 & set FIXTURE_HEALTHY=true",
		},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]any{
				"issue_id":         "iss-comment-1",
				"summary":          "Fixture summary",
				"root_cause":       "Fixture root cause",
				"severity":         "HIGH",
				"remediation_plan": "Fixture remediation plan",
				"action_type":      tc.action,
				"proposed_command": tc.command,
				"confidence_score": 0.9,
			})
			if err != nil {
				t.Fatalf("json.Marshal() error = %v", err)
			}
			diag, err := ParseDiagnosisJSON(string(payload), "iss-comment-1", "test-provider")
			if err != nil {
				t.Fatalf("ParseDiagnosisJSON(%q) unexpected error: %v", tc.command, err)
			}
			if err := ValidateDiagnosis(diag, "iss-comment-1"); err != nil {
				t.Fatalf("ValidateDiagnosis(%q) unexpected error: %v", tc.command, err)
			}
		})
	}

	rejected := []struct {
		name    string
		command string
	}{
		{
			name:    "newline escape into shell command",
			command: "# inspect logs\nrm -rf /",
		},
		{
			name:    "newline escape into kubectl",
			command: "# inspect logs\nkubectl delete ns prod",
		},
		{
			name:    "carriage return injection",
			command: "# inspect logs\rkubectl delete pod payments",
		},
		{
			name:    "ansi escape control char",
			command: "# inspect logs \x1b[31mhidden",
		},
		{
			name:    "null control char",
			command: "# inspect logs\x00hidden",
		},
		{
			name:    "unicode line separator escape",
			command: "# inspect logs\u2028rm -rf /",
		},
		{
			name:    "embedded credential in comment",
			command: "# use --token=secret-value-123 when checking",
		},
		{
			name:    "credential URL in comment",
			command: "# check https://admin:supersecret@db.internal/status",
		},
		{
			name:    "non-comment kubectl still rejects single quotes",
			command: "kubectl get pods 'payments'",
		},
		{
			name:    "non-comment kubectl still rejects double quotes",
			command: "kubectl get pods \"payments\"",
		},
		{
			name:    "non-comment git still rejects chaining",
			command: "git status && rm -rf /",
		},
	}

	for _, tc := range rejected {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]any{
				"issue_id":         "iss-comment-1",
				"summary":          "Fixture summary",
				"root_cause":       "Fixture root cause",
				"severity":         "HIGH",
				"remediation_plan": "Fixture remediation plan",
				"action_type":      ActionManual,
				"proposed_command": tc.command,
				"confidence_score": 0.9,
			})
			if err != nil {
				t.Fatalf("json.Marshal() error = %v", err)
			}
			if _, err := ParseDiagnosisJSON(string(payload), "iss-comment-1", "test-provider"); err == nil {
				t.Fatalf("ParseDiagnosisJSON(%q) unexpectedly accepted unsafe command/comment", tc.command)
			}
		})
	}

	t.Run("reject/configured secret literal in comment", func(t *testing.T) {
		configuredSecret := "super-secret-comment-token"
		payload, err := json.Marshal(map[string]any{
			"issue_id":         "iss-comment-secret",
			"summary":          "Fixture summary",
			"root_cause":       "Fixture root cause",
			"severity":         "HIGH",
			"remediation_plan": "Fixture remediation plan",
			"action_type":      ActionManual,
			"proposed_command": "# inspect secret " + configuredSecret,
			"confidence_score": 0.9,
		})
		if err != nil {
			t.Fatalf("json.Marshal() error = %v", err)
		}
		if _, err := ParseDiagnosisJSON(string(payload), "iss-comment-secret", "test-provider", configuredSecret); err == nil {
			t.Fatal("ParseDiagnosisJSON() unexpectedly accepted comment containing configured secret")
		}
	})
}
