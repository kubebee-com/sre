package legacyagent

import (
	"context"
	"slices"
	"testing"

	"github.com/kubebee-com/sre/pkg/scanner"
)

func TestDispatchDeadlinePreservesCriticalAlertBound(t *testing.T) {
	issue := &scanner.Issue{Severity: scanner.SeverityHigh}
	run := &alertTriage{candidates: map[*scanner.Issue]*alertDiagnosis{issue: {issue: issue, done: make(chan struct{})}}}
	if run.dispatchWait() != preAlertLimits.budget || run.dispatchWait() <= preAlertLimits.wait {
		t.Fatal("noncritical findings lost their remaining diagnosis window")
	}
	critical := &scanner.Issue{Severity: scanner.SeverityCritical}
	run.candidates[critical] = &alertDiagnosis{issue: critical, done: make(chan struct{})}
	if run.dispatchWait() != preAlertLimits.wait {
		t.Fatal("critical alert delayed behind other findings")
	}
}

func TestStartupDispatchOnlyDefersOwnReadiness(t *testing.T) {
	ctx := context.WithValue(context.Background(), startupKey{}, startupPod{"sre", "sre-agent-59c9c9c686-cvtxv"})
	issues := []*scanner.Issue{
		{Namespace: "sre", Name: "sre-agent", Category: scanner.CategoryDeploymentMismatch},
		{Namespace: "sre", Name: "sre-agent", Category: scanner.CategoryServiceNoEndpoint},
		{Namespace: "sre", Name: "sre-agent-59c9c9c686", Category: scanner.CategoryReplicaSetStuck, Summary: "ReplicaSet is not ready: ReadyReplicasMismatch"},
		{Namespace: "sre", Name: "sre-agent-59c9c9c686", Category: scanner.CategoryReplicaSetStuck, Summary: "ReplicaSet is not ready: FailedCreate"},
		{Namespace: "sre", Name: "sre-agent", Category: scanner.CategoryCrashLoop},
		{Namespace: "other", Name: "sre-agent", Category: scanner.CategoryServiceNoEndpoint},
		{Namespace: "sre", Name: "other", Category: scanner.CategoryDeploymentMismatch},
		{Namespace: "sre", Name: "sre-agent", Category: scanner.CategoryServiceNoEndpoint},
	}
	for _, i := range issues {
		i.Severity = scanner.SeverityHigh
	}
	issues[len(issues)-1].Severity = scanner.SeverityCritical
	all := slices.Clone(issues)
	if !slices.Equal(startupDispatch(ctx, issues), all[3:]) || !slices.Equal(startupDispatch(context.Background(), issues), all) {
		t.Fatal("startup filtering lost a real failure or changed a later scan")
	}
}
