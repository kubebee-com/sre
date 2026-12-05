package remediation

import (
	"context"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	"k8s.io/client-go/kubernetes/fake"
)

func TestEngineProposals(t *testing.T) {
	fakeClient := fake.NewSimpleClientset()
	engine := NewEngine(fakeClient)

	now := time.Now()
	issue := &scanner.Issue{
		ID:            "test-issue-1",
		Namespace:     "default",
		Kind:          "Pod",
		Name:          "api-server-xyz",
		Severity:      scanner.SeverityHigh,
		Category:      scanner.CategoryCrashLoop,
		Summary:       "Pod crashing repeatedly",
		FirstObserved: now,
		LastObserved:  now,
	}

	diag := &triage.Diagnosis{
		IssueID:         issue.ID,
		Summary:         "Crashing due to missing DB config",
		RootCause:       "ConfigMap missing key",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Manual intervention required",
		ActionType:      triage.ActionManual,
		ProposedCommand: "kubectl get configmap",
		ConfidenceScore: 0.95,
		ProviderName:    "TestProvider",
	}

	prop := engine.CreateProposal(issue, diag)
	if prop == nil {
		t.Fatal("expected proposal to be created, got nil")
	}

	if prop.Status != StatusPending {
		t.Fatalf("expected status %s, got %s", StatusPending, prop.Status)
	}

	// Test list proposals
	props := engine.ListProposals()
	if len(props) != 1 {
		t.Fatalf("expected 1 proposal, got %d", len(props))
	}

	// Test reject proposal
	_, err := engine.Reject(prop.ID, "false alarm")
	if err != nil {
		t.Fatalf("reject returned error: %v", err)
	}

	p, ok := engine.GetProposal(prop.ID)
	if !ok {
		t.Fatalf("get proposal failed")
	}
	if p.Status != StatusRejected {
		t.Fatalf("expected status %s, got %s", StatusRejected, p.Status)
	}

	// Test approve Manual action
	prop2 := engine.CreateProposal(issue, diag)
	_, err = engine.Approve(context.Background(), prop2.ID, "admin-user")
	if err != nil {
		t.Fatalf("approve failed: %v", err)
	}

	// Give async execution a moment
	time.Sleep(50 * time.Millisecond)

	p2, ok := engine.GetProposal(prop2.ID)
	if !ok {
		t.Fatalf("get proposal 2 failed")
	}
	if p2.Status != StatusCompleted {
		t.Fatalf("expected status %s for manual proposal after approval, got %s", StatusCompleted, p2.Status)
	}
}

func TestEngineAgentExecutionTimeout(t *testing.T) {
	newEngine := func(delay time.Duration, agentTimeout time.Duration) *Engine {
		exec := executorFunc(func(ctx context.Context, _ *Proposal) (string, error) {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-timer.C:
				return "executed cleanly", nil
			}
		})
		return NewEngineWithVerificationOptions(fake.NewSimpleClientset(), EngineOptions{
			Executor:         exec,
			ExecutionTimeout: 20 * time.Millisecond,
		}, EngineVerificationOptions{
			Verifier:              staticVerifier{result: VerificationResult{Status: VerificationStatusVerified}},
			AgentExecutionTimeout: agentTimeout,
		})
	}

	for _, action := range []triage.ActionType{triage.ActionAgentRemediation, triage.ActionGitOpsPR} {
		t.Run("succeeds past short execution timeout/"+string(action), func(t *testing.T) {
			engine := newEngine(60*time.Millisecond, 500*time.Millisecond)
			defer engine.Close()

			issue := &scanner.Issue{
				ID:                    "agent-timeout-ok-" + string(action),
				Namespace:             "default",
				Kind:                  "Pod",
				Name:                  "api-server-xyz",
				TargetUID:             "uid-1",
				TargetResourceVersion: "1",
			}
			prop, err := engine.CreateProposalForActor(issue, &triage.Diagnosis{
				IssueID:         issue.ID,
				Summary:         "Agent fix required",
				RootCause:       "Config regression",
				Severity:        scanner.SeverityHigh,
				RemediationPlan: "Apply sandboxed fix",
				ActionType:      action,
				ProposedCommand: "# apply via agent harness",
				ConfidenceScore: 0.9,
			}, "scanner")
			if err != nil {
				t.Fatalf("CreateProposalForActor() error = %v", err)
			}
			if _, err := engine.Approve(context.Background(), prop.ID, "operator"); err != nil {
				t.Fatalf("Approve() error = %v", err)
			}
			waitForStatus(t, engine, prop.ID, StatusCompleted)
			completed, ok := engine.GetProposal(prop.ID)
			if !ok {
				t.Fatalf("GetProposal(%q) returned false", prop.ID)
			}
			if completed.ExecutionError != "" {
				t.Fatalf("unexpected ExecutionError: %q", completed.ExecutionError)
			}
		})
	}

	t.Run("deterministic action remains bounded by ExecutionTimeout", func(t *testing.T) {
		engine := newEngine(80*time.Millisecond, 500*time.Millisecond)
		defer engine.Close()

		issue := &scanner.Issue{
			ID:                    "direct-timeout-bounded",
			Namespace:             "default",
			Kind:                  "Pod",
			Name:                  "api-server-xyz",
			TargetUID:             "uid-2",
			TargetResourceVersion: "1",
		}
		prop, err := engine.CreateProposalForActor(issue, &triage.Diagnosis{
			IssueID:         issue.ID,
			Summary:         "Restart pod",
			RootCause:       "Deadlock",
			Severity:        scanner.SeverityHigh,
			RemediationPlan: "Restart pod",
			ActionType:      triage.ActionRestartPod,
			ProposedCommand: "kubectl delete pod api-server-xyz -n default",
			ConfidenceScore: 0.9,
		}, "scanner")
		if err != nil {
			t.Fatalf("CreateProposalForActor() error = %v", err)
		}
		if _, err := engine.Approve(context.Background(), prop.ID, "operator"); err != nil {
			t.Fatalf("Approve() error = %v", err)
		}
		waitForStatus(t, engine, prop.ID, StatusFailed)
		failed, ok := engine.GetProposal(prop.ID)
		if !ok {
			t.Fatalf("GetProposal(%q) returned false", prop.ID)
		}
		if failed.ExecutionError == "" {
			t.Fatal("expected deterministic action past ExecutionTimeout to record ExecutionError")
		}
	})

	t.Run("explicit AgentExecutionTimeout bounds slow agent execution", func(t *testing.T) {
		engine := newEngine(120*time.Millisecond, 25*time.Millisecond)
		defer engine.Close()

		issue := &scanner.Issue{
			ID:                    "agent-timeout-exceeded",
			Namespace:             "default",
			Kind:                  "Pod",
			Name:                  "api-server-xyz",
			TargetUID:             "uid-3",
			TargetResourceVersion: "1",
		}
		prop, err := engine.CreateProposalForActor(issue, &triage.Diagnosis{
			IssueID:         issue.ID,
			Summary:         "Agent fix required",
			RootCause:       "Config regression",
			Severity:        scanner.SeverityHigh,
			RemediationPlan: "Apply sandboxed fix",
			ActionType:      triage.ActionAgentRemediation,
			ProposedCommand: "# apply via agent harness",
			ConfidenceScore: 0.9,
		}, "scanner")
		if err != nil {
			t.Fatalf("CreateProposalForActor() error = %v", err)
		}
		if _, err := engine.Approve(context.Background(), prop.ID, "operator"); err != nil {
			t.Fatalf("Approve() error = %v", err)
		}
		waitForStatus(t, engine, prop.ID, StatusFailed)
		failed, ok := engine.GetProposal(prop.ID)
		if !ok {
			t.Fatalf("GetProposal(%q) returned false", prop.ID)
		}
		if failed.ExecutionError == "" {
			t.Fatal("expected slow agent action past AgentExecutionTimeout to fail")
		}
	})

	t.Run("default AgentExecutionTimeout exceeds direct 30s default", func(t *testing.T) {
		engine := NewEngine(fake.NewSimpleClientset())
		defer engine.Close()

		agentTimeout := engine.executionTimeoutForProposal(&Proposal{
			Diagnosis: &triage.Diagnosis{ActionType: triage.ActionAgentRemediation},
		})
		gitOpsTimeout := engine.executionTimeoutForProposal(&Proposal{
			Diagnosis: &triage.Diagnosis{ActionType: triage.ActionGitOpsPR},
		})
		directTimeout := engine.executionTimeoutForProposal(&Proposal{
			Diagnosis: &triage.Diagnosis{ActionType: triage.ActionRestartPod},
		})
		if directTimeout != defaultExecutionTimeout {
			t.Fatalf("direct timeout = %s, want %s", directTimeout, defaultExecutionTimeout)
		}
		if agentTimeout != defaultAgentExecutionTimeout || agentTimeout <= directTimeout {
			t.Fatalf("agent timeout = %s, want %s (> %s)", agentTimeout, defaultAgentExecutionTimeout, directTimeout)
		}
		if gitOpsTimeout != defaultAgentExecutionTimeout {
			t.Fatalf("gitops timeout = %s, want %s", gitOpsTimeout, defaultAgentExecutionTimeout)
		}
	})
}
