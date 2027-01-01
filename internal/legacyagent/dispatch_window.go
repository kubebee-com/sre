package legacyagent

import (
	"context"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
)

// A critical finding caps the entire batch at the short dispatch deadline.
// Otherwise a pending diagnosis can finish within the existing scan budget.
func (t *alertTriage) dispatchWait() time.Duration {
	for issue := range t.candidates {
		if issue.Severity == scanner.SeverityCritical {
			return preAlertLimits.wait
		}
	}
	return max(preAlertLimits.wait, preAlertLimits.budget)
}

type startupKey struct{}
type startupPod struct{ namespace, name string }

// The first periodic scan gates readiness. Its snapshot necessarily predates
// the local ready endpoint. Keep it on the dashboard and recheck next scan.
func startupDispatch(ctx context.Context, issues []*scanner.Issue) []*scanner.Issue {
	pod, ok := ctx.Value(startupKey{}).(startupPod)
	if !ok || pod.namespace == "" || !strings.HasPrefix(pod.name, "sre-agent-") {
		return issues
	}
	replicaSet, suffix, ok := strings.Cut(strings.TrimPrefix(pod.name, "sre-agent-"), "-")
	if !ok || replicaSet == "" || suffix == "" || strings.Contains(suffix, "-") {
		return issues
	}
	out := make([]*scanner.Issue, 0, len(issues))
	for _, issue := range issues {
		if issue.Namespace == pod.namespace && issue.Severity == scanner.SeverityHigh {
			switch issue.Category {
			case scanner.CategoryDeploymentMismatch, scanner.CategoryServiceNoEndpoint:
				if issue.Name == "sre-agent" {
					continue
				}
			case scanner.CategoryReplicaSetStuck:
				if issue.Name == "sre-agent-"+replicaSet && issue.Summary == "ReplicaSet is not ready: ReadyReplicasMismatch" {
					continue
				}
			}
		}
		out = append(out, issue)
	}
	return out
}
