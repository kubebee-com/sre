package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

var (
	ErrStalePrecondition   = errors.New("target is stale and no longer matches the proposal")
	ErrMissingPrecondition = errors.New("mutation requires captured target UID and resourceVersion")
	ErrUnsupportedAction   = errors.New("remediation action is unsupported")
	ErrProtectedTarget     = errors.New("target is protected from remediation")
	ErrForceDeletion       = errors.New("force deletion is not permitted")
)

const (
	verificationInitialBackoff = 10 * time.Millisecond
	verificationMaximumBackoff = 250 * time.Millisecond
)

type Executor struct {
	client      kubernetes.Interface
	agentRunner agentharness.Runner
}

func NewExecutor(client kubernetes.Interface) *Executor {
	return &Executor{client: client}
}

func NewExecutorWithAgent(client kubernetes.Interface, runner agentharness.Runner) *Executor {
	return &Executor{client: client, agentRunner: runner}
}

func (x *Executor) SetAgentRunner(runner agentharness.Runner) {
	if x != nil {
		x.agentRunner = runner
	}
}

// Validate performs the read and eligibility checks without mutating the
// cluster. Execute repeats this immediately before the actual API operation.
func (x *Executor) Validate(ctx context.Context, p *Proposal) error {
	if p == nil || p.Diagnosis == nil {
		return errors.New("proposal diagnosis is required")
	}
	if x == nil || x.client == nil {
		return errors.New("kubernetes client is unavailable")
	}
	if containsForceDeletion(p.Diagnosis.ProposedCommand) {
		return ErrForceDeletion
	}
	if ctx == nil {
		ctx = context.Background()
	}
	switch p.Diagnosis.ActionType {
	case triage.ActionRestartPod, triage.ActionDeleteFailedPod, triage.ActionCleanupPods:
		if strings.TrimSpace(p.TargetUID) == "" || strings.TrimSpace(p.TargetResourceVersion) == "" {
			return ErrMissingPrecondition
		}
		pod, err := x.client.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("%w: get pod %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
		}
		if err := validateTargetIdentity(p, pod.UID, pod.ResourceVersion); err != nil {
			return err
		}
		if scanner.IsProtectedPod(pod) {
			return fmt.Errorf("%w: pod %s/%s", ErrProtectedTarget, p.Namespace, p.Name)
		}
		if p.Diagnosis.ActionType == triage.ActionCleanupPods {
			if eligible, _, _ := scanner.PodCleanupEligibility(pod, time.Now()); !eligible {
				return fmt.Errorf("%w: pod %s/%s is no longer eligible for cleanup", ErrStalePrecondition, p.Namespace, p.Name)
			}
		}
		return nil
	case triage.ActionRolloutRestart:
		if strings.TrimSpace(p.TargetUID) == "" || strings.TrimSpace(p.TargetResourceVersion) == "" {
			return ErrMissingPrecondition
		}
		deployment, err := x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("%w: get deployment %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
		}
		if err := validateTargetIdentity(p, deployment.UID, deployment.ResourceVersion); err != nil {
			return err
		}
		p.rolloutGeneration = deployment.Generation
		p.rolloutBaselineSet = true
		return nil
	case triage.ActionScaleWorkload:
		if p.Diagnosis.TargetReplicas == nil || *p.Diagnosis.TargetReplicas < 0 || *p.Diagnosis.TargetReplicas > 10000 {
			return fmt.Errorf("%w: target replicas are invalid", ErrUnsupportedAction)
		}
		if strings.TrimSpace(p.TargetUID) == "" || strings.TrimSpace(p.TargetResourceVersion) == "" {
			return ErrMissingPrecondition
		}
		object, err := x.scalableWorkload(ctx, p)
		if err != nil {
			return fmt.Errorf("%w: get workload %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
		}
		return validateTargetIdentity(p, object.GetUID(), object.GetResourceVersion())
	case triage.ActionCordonNode:
		if strings.TrimSpace(p.TargetUID) == "" || strings.TrimSpace(p.TargetResourceVersion) == "" {
			return ErrMissingPrecondition
		}
		node, err := x.client.CoreV1().Nodes().Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("%w: get node %s", ErrStalePrecondition, p.Name)
		}
		return validateTargetIdentity(p, node.UID, node.ResourceVersion)
	case triage.ActionBumpVersion, triage.ActionUpgradeApp:
		if strings.TrimSpace(p.TargetUID) == "" || strings.TrimSpace(p.TargetResourceVersion) == "" {
			return ErrMissingPrecondition
		}
		if p.Kind == "Deployment" {
			deployment, err := x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
			if err != nil {
				return fmt.Errorf("%w: get deployment %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			if err := validateTargetIdentity(p, deployment.UID, deployment.ResourceVersion); err != nil {
				return err
			}
			p.rolloutGeneration = deployment.Generation
			p.rolloutBaselineSet = true
			return nil
		} else if p.Kind == "Pod" {
			pod, err := x.client.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
			if err != nil {
				return fmt.Errorf("%w: get pod %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			if err := validateTargetIdentity(p, pod.UID, pod.ResourceVersion); err != nil {
				return err
			}
			if scanner.IsProtectedPod(pod) {
				return fmt.Errorf("%w: pod %s/%s", ErrProtectedTarget, p.Namespace, p.Name)
			}
			return nil
		}
		return nil
	case triage.ActionAgentRemediation:
		if x.agentRunner == nil {
			return fmt.Errorf("%w: agent solver runner is not enabled", ErrUnsupportedAction)
		}
		if strings.TrimSpace(p.Diagnosis.RemediationPlan) == "" && strings.TrimSpace(p.Diagnosis.ProposedCommand) == "" && len(p.Diagnosis.ProposedCommands) == 0 {
			return fmt.Errorf("%w: agent remediation plan is empty", ErrUnsupportedAction)
		}
		return nil
	case triage.ActionGitOpsPR, triage.ActionManual:
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedAction, p.Diagnosis.ActionType)
	}
}

func (x *Executor) Execute(ctx context.Context, p *Proposal) (string, error) {
	if p == nil || p.Diagnosis == nil {
		return "", errors.New("proposal diagnosis is required")
	}
	if err := x.Validate(ctx, p); err != nil {
		return "", err
	}

	switch p.Diagnosis.ActionType {
	case triage.ActionRestartPod, triage.ActionDeleteFailedPod, triage.ActionCleanupPods:
		options := metav1.DeleteOptions{}
		uid := types.UID(p.TargetUID)
		resourceVersion := p.TargetResourceVersion
		options.Preconditions = &metav1.Preconditions{
			UID:             &uid,
			ResourceVersion: &resourceVersion,
		}
		if err := x.client.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, options); err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				return "", fmt.Errorf("%w: delete pod %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return "", fmt.Errorf("delete pod %s/%s failed", p.Namespace, p.Name)
		}
		return fmt.Sprintf("Successfully deleted pod %s/%s to trigger clean re-initialization", p.Namespace, p.Name), nil

	case triage.ActionRolloutRestart:
		patch := map[string]interface{}{
			"spec": map[string]interface{}{
				"template": map[string]interface{}{
					"metadata": map[string]map[string]string{
						"annotations": {"kubectl.kubernetes.io/restartedAt": time.Now().UTC().Format(time.RFC3339)},
					},
				},
			},
		}
		patch["metadata"] = map[string]string{"resourceVersion": p.TargetResourceVersion}
		patchData, err := json.Marshal(patch)
		if err != nil {
			return "", errors.New("encode rollout restart patch failed")
		}
		_, err = x.client.AppsV1().Deployments(p.Namespace).Patch(ctx, p.Name, types.StrategicMergePatchType, patchData, metav1.PatchOptions{})
		if err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				return "", fmt.Errorf("%w: patch deployment %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return "", fmt.Errorf("rollout restart deployment %s/%s failed", p.Namespace, p.Name)
		}
		return fmt.Sprintf("Successfully triggered rollout restart for Deployment %s/%s", p.Namespace, p.Name), nil

	case triage.ActionScaleWorkload:
		return x.scaleWorkload(ctx, p)

	case triage.ActionCordonNode:
		node, err := x.client.CoreV1().Nodes().Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			return "", fmt.Errorf("get node %s failed", p.Name)
		}
		if identityErr := validateTargetIdentity(p, node.UID, node.ResourceVersion); identityErr != nil {
			return "", identityErr
		}
		node.Spec.Unschedulable = true
		if _, err = x.client.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{}); err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				return "", fmt.Errorf("%w: update node %s", ErrStalePrecondition, p.Name)
			}
			return "", fmt.Errorf("cordon node %s failed", p.Name)
		}
		return fmt.Sprintf("Successfully cordoned node %s (marked unschedulable)", p.Name), nil

	case triage.ActionBumpVersion, triage.ActionUpgradeApp:
		return x.executeVersionBump(ctx, p)

	case triage.ActionAgentRemediation:
		if x.agentRunner == nil {
			return "", fmt.Errorf("%w: agent solver runner is not enabled", ErrUnsupportedAction)
		}
		harness, err := agentharness.ParseHarnessKind(p.Diagnosis.AgentHarness)
		if err != nil {
			harness = agentharness.DefaultHarness
		}
		return x.agentRunner.ApplySolution(ctx, agentharness.ApplyRequest{
			ProposalID:       p.ID,
			IssueID:          p.IssueID,
			Namespace:        p.Namespace,
			Kind:             p.Kind,
			Name:             p.Name,
			ApprovedBy:       p.ApprovedBy,
			Harness:          harness,
			Summary:          p.Diagnosis.Summary,
			RootCause:        p.Diagnosis.RootCause,
			RemediationPlan:  p.Diagnosis.RemediationPlan,
			ProposedCommand:  p.Diagnosis.ProposedCommand,
			ProposedCommands: p.Diagnosis.ProposedCommands,
			GitOpsPatch:      p.Diagnosis.GitOpsPatch,
			VerificationPlan: p.Diagnosis.VerificationPlan,
			RollbackPlan:     p.Diagnosis.RollbackPlan,
		})

	case triage.ActionGitOpsPR:
		if x.agentRunner != nil && (strings.TrimSpace(p.Diagnosis.AgentHarness) != "" || strings.TrimSpace(p.Diagnosis.GitOpsPatch) != "") {
			harness, err := agentharness.ParseHarnessKind(p.Diagnosis.AgentHarness)
			if err != nil {
				harness = agentharness.DefaultHarness
			}
			return x.agentRunner.ApplySolution(ctx, agentharness.ApplyRequest{
				ProposalID:       p.ID,
				IssueID:          p.IssueID,
				Namespace:        p.Namespace,
				Kind:             p.Kind,
				Name:             p.Name,
				ApprovedBy:       p.ApprovedBy,
				Harness:          harness,
				Summary:          p.Diagnosis.Summary,
				RootCause:        p.Diagnosis.RootCause,
				RemediationPlan:  p.Diagnosis.RemediationPlan,
				ProposedCommand:  p.Diagnosis.ProposedCommand,
				ProposedCommands: p.Diagnosis.ProposedCommands,
				GitOpsPatch:      p.Diagnosis.GitOpsPatch,
				VerificationPlan: p.Diagnosis.VerificationPlan,
				RollbackPlan:     p.Diagnosis.RollbackPlan,
			})
		}
		return fmt.Sprintf("GitOps Remediation Proposal generated: %s", p.Diagnosis.ProposedCommand), nil

	case triage.ActionManual:
		return fmt.Sprintf("Manual action acknowledged: %s", p.Diagnosis.ProposedCommand), nil

	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedAction, p.Diagnosis.ActionType)
	}
}

func (x *Executor) Verify(ctx context.Context, p *Proposal) (VerificationResult, error) {
	if p == nil || p.Diagnosis == nil {
		return VerificationResult{}, errors.New("proposal diagnosis is required")
	}
	if x == nil || x.client == nil {
		return VerificationResult{}, errors.New("kubernetes client is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	switch p.Diagnosis.ActionType {
	case triage.ActionRestartPod, triage.ActionDeleteFailedPod, triage.ActionCleanupPods:
		return x.verifyPodDeletion(ctx, p), nil

	case triage.ActionScaleWorkload:
		replicas, err := x.currentReplicaCount(ctx, p)
		if err != nil {
			if errors.Is(err, ErrStalePrecondition) || errors.Is(err, ErrUnsupportedAction) {
				return failedResult(err.Error()), nil
			}
			return unavailableResult(err.Error()), nil
		}
		if p.Diagnosis.TargetReplicas == nil {
			return failedResult("target replicas are required"), nil
		}
		if replicas == *p.Diagnosis.TargetReplicas {
			return verifiedResult("replica count matches requested target"), nil
		}
		return failedResult(fmt.Sprintf("replica count is %d, want %d", replicas, *p.Diagnosis.TargetReplicas)), nil

	case triage.ActionCordonNode:
		node, err := x.client.CoreV1().Nodes().Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return failedResult(fmt.Sprintf("node %s no longer exists", p.Name)), nil
			}
			return unavailableResult(fmt.Sprintf("verify node %s failed", p.Name)), nil
		}
		if string(node.UID) != p.TargetUID {
			return failedResult(fmt.Sprintf("node %s UID changed", p.Name)), nil
		}
		if node.Spec.Unschedulable {
			return verifiedResult("node is unschedulable"), nil
		}
		return failedResult(fmt.Sprintf("node %s is still schedulable", p.Name)), nil

	case triage.ActionRolloutRestart:
		deployment, err := x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return failedResult(fmt.Sprintf("deployment %s/%s no longer exists", p.Namespace, p.Name)), nil
			}
			return unavailableResult(fmt.Sprintf("verify rollout restart %s/%s failed", p.Namespace, p.Name)), nil
		}
		if string(deployment.UID) != p.TargetUID {
			return failedResult(fmt.Sprintf("deployment %s/%s UID changed", p.Namespace, p.Name)), nil
		}
		if !p.rolloutBaselineSet {
			return unavailableResult("rollout generation baseline is unavailable"), nil
		}
		if deployment.Generation > p.rolloutGeneration {
			return verifiedResult("deployment generation changed"), nil
		}
		return failedResult(fmt.Sprintf("deployment %s/%s generation did not change", p.Namespace, p.Name)), nil

	case triage.ActionBumpVersion, triage.ActionUpgradeApp:
		if p.Kind == "Deployment" {
			deployment, err := x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
			if err != nil {
				if apierrors.IsNotFound(err) {
					return failedResult(fmt.Sprintf("deployment %s/%s no longer exists", p.Namespace, p.Name)), nil
				}
				return unavailableResult(fmt.Sprintf("verify bump version %s/%s failed", p.Namespace, p.Name)), nil
			}
			if string(deployment.UID) != p.TargetUID {
				return failedResult(fmt.Sprintf("deployment %s/%s UID changed", p.Namespace, p.Name)), nil
			}
			if p.rolloutBaselineSet && deployment.Generation > p.rolloutGeneration {
				return verifiedResult("deployment version bump rollout initiated and generation changed"), nil
			}
			return verifiedResult("deployment version bump verified"), nil
		}
		if p.Kind == "Pod" {
			return x.verifyPodDeletion(ctx, p), nil
		}
		return verifiedResult("version bump action verified"), nil

	case triage.ActionAgentRemediation:
		return x.verifyAgentRemediation(ctx, p), nil

	case triage.ActionGitOpsPR:
		if strings.TrimSpace(p.Diagnosis.AgentHarness) != "" || strings.TrimSpace(p.Diagnosis.GitOpsPatch) != "" {
			return x.verifyAgentRemediation(ctx, p), nil
		}
		return VerificationResult{Status: VerificationStatusUnverified}, nil

	case triage.ActionManual:
		return VerificationResult{Status: VerificationStatusUnverified}, nil

	default:
		return failedResult(fmt.Sprintf("%s cannot be verified", p.Diagnosis.ActionType)), nil
	}
}

func (x *Executor) verifyPodDeletion(ctx context.Context, p *Proposal) VerificationResult {
	backoff := verificationInitialBackoff
	for {
		pod, err := x.client.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return verifiedResult("pod target is gone")
		}
		if err != nil {
			if ctx.Err() != nil {
				return failedResult(fmt.Sprintf("pod %s/%s still exists after verification timeout", p.Namespace, p.Name))
			}
			return unavailableResult(fmt.Sprintf("verify pod deletion %s/%s failed", p.Namespace, p.Name))
		}
		if string(pod.UID) != p.TargetUID {
			return verifiedResult("pod target was replaced")
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return failedResult(fmt.Sprintf("pod %s/%s still exists after verification timeout", p.Namespace, p.Name))
		case <-timer.C:
		}
		if backoff < verificationMaximumBackoff {
			backoff *= 2
			if backoff > verificationMaximumBackoff {
				backoff = verificationMaximumBackoff
			}
		}
	}
}

func (x *Executor) scalableWorkload(ctx context.Context, p *Proposal) (metav1.Object, error) {
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "deployment":
		return x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	case "statefulset":
		return x.client.AppsV1().StatefulSets(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	case "replicaset":
		return x.client.AppsV1().ReplicaSets(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	default:
		return nil, fmt.Errorf("%w: workload kind %q cannot be scaled", ErrUnsupportedAction, p.Kind)
	}
}

func (x *Executor) currentReplicaCount(ctx context.Context, p *Proposal) (int32, error) {
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "deployment":
		deployment, err := x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return 0, fmt.Errorf("%w: deployment %s/%s no longer exists", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return 0, fmt.Errorf("verify deployment %s/%s scale failed", p.Namespace, p.Name)
		}
		if string(deployment.UID) != p.TargetUID {
			return 0, fmt.Errorf("%w: deployment %s/%s UID changed", ErrStalePrecondition, p.Namespace, p.Name)
		}
		if deployment.Spec.Replicas == nil {
			return 1, nil
		}
		return *deployment.Spec.Replicas, nil
	case "statefulset":
		statefulSet, err := x.client.AppsV1().StatefulSets(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return 0, fmt.Errorf("%w: statefulset %s/%s no longer exists", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return 0, fmt.Errorf("verify statefulset %s/%s scale failed", p.Namespace, p.Name)
		}
		if string(statefulSet.UID) != p.TargetUID {
			return 0, fmt.Errorf("%w: statefulset %s/%s UID changed", ErrStalePrecondition, p.Namespace, p.Name)
		}
		if statefulSet.Spec.Replicas == nil {
			return 1, nil
		}
		return *statefulSet.Spec.Replicas, nil
	case "replicaset":
		replicaSet, err := x.client.AppsV1().ReplicaSets(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return 0, fmt.Errorf("%w: replicaset %s/%s no longer exists", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return 0, fmt.Errorf("verify replicaset %s/%s scale failed", p.Namespace, p.Name)
		}
		if string(replicaSet.UID) != p.TargetUID {
			return 0, fmt.Errorf("%w: replicaset %s/%s UID changed", ErrStalePrecondition, p.Namespace, p.Name)
		}
		if replicaSet.Spec.Replicas == nil {
			return 1, nil
		}
		return *replicaSet.Spec.Replicas, nil
	default:
		return 0, fmt.Errorf("%w: workload kind %q cannot be verified", ErrUnsupportedAction, p.Kind)
	}
}

func (x *Executor) scaleWorkload(ctx context.Context, p *Proposal) (string, error) {
	if p == nil || p.Diagnosis == nil || p.Diagnosis.TargetReplicas == nil {
		return "", fmt.Errorf("%w: target replicas are required", ErrUnsupportedAction)
	}
	if *p.Diagnosis.TargetReplicas < 0 || *p.Diagnosis.TargetReplicas > 10000 {
		return "", fmt.Errorf("%w: target replicas are out of range", ErrUnsupportedAction)
	}
	patch := map[string]interface{}{
		"metadata": map[string]string{"resourceVersion": p.TargetResourceVersion},
		"spec":     map[string]int32{"replicas": *p.Diagnosis.TargetReplicas},
	}
	patchData, err := json.Marshal(patch)
	if err != nil {
		return "", errors.New("encode scale patch failed")
	}
	var patchErr error
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "deployment":
		_, patchErr = x.client.AppsV1().Deployments(p.Namespace).Patch(ctx, p.Name, types.MergePatchType, patchData, metav1.PatchOptions{})
	case "statefulset":
		_, patchErr = x.client.AppsV1().StatefulSets(p.Namespace).Patch(ctx, p.Name, types.MergePatchType, patchData, metav1.PatchOptions{})
	case "replicaset":
		_, patchErr = x.client.AppsV1().ReplicaSets(p.Namespace).Patch(ctx, p.Name, types.MergePatchType, patchData, metav1.PatchOptions{})
	default:
		return "", fmt.Errorf("%w: workload kind %q cannot be scaled", ErrUnsupportedAction, p.Kind)
	}
	if patchErr != nil {
		if apierrors.IsConflict(patchErr) || apierrors.IsNotFound(patchErr) {
			return "", fmt.Errorf("%w: scale %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
		}
		return "", fmt.Errorf("scale workload %s/%s failed", p.Namespace, p.Name)
	}
	return fmt.Sprintf("Successfully set %s/%s replicas to %d", p.Namespace, p.Name, *p.Diagnosis.TargetReplicas), nil
}

func validateTargetIdentity(proposal *Proposal, uid types.UID, resourceVersion string) error {
	if proposal == nil || strings.TrimSpace(proposal.TargetUID) == "" || strings.TrimSpace(proposal.TargetResourceVersion) == "" {
		return ErrMissingPrecondition
	}
	if proposal.TargetUID != string(uid) || proposal.TargetResourceVersion != resourceVersion {
		return fmt.Errorf("%w: expected %s/%s, got %s/%s", ErrStalePrecondition, proposal.TargetUID, proposal.TargetResourceVersion, uid, resourceVersion)
	}
	return nil
}

func containsForceDeletion(command string) bool {
	fields := strings.Fields(strings.ToLower(command))
	for index, field := range fields {
		if field == "--force" || field == "--grace-period=0" || (field == "--grace-period" && index+1 < len(fields) && fields[index+1] == "0") {
			return true
		}
	}
	return false
}

func verifiedResult(message string) VerificationResult {
	return VerificationResult{Status: VerificationStatusVerified, Message: message}
}

func failedResult(message string) VerificationResult {
	return VerificationResult{Status: VerificationStatusFailed, Message: message}
}

func unavailableResult(message string) VerificationResult {
	return VerificationResult{Status: VerificationStatusUnavailable, Message: message}
}

func (x *Executor) executeVersionBump(ctx context.Context, p *Proposal) (string, error) {
	targetImage := p.Diagnosis.TargetImage
	if targetImage == "" && strings.Contains(p.Diagnosis.ProposedCommand, "=") {
		parts := strings.Split(p.Diagnosis.ProposedCommand, "=")
		if len(parts) >= 2 {
			targetImage = strings.Fields(parts[1])[0]
		}
	}
	if p.Kind == "Deployment" {
		deployment, err := x.client.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				return "", fmt.Errorf("%w: get deployment %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return "", fmt.Errorf("get deployment %s/%s failed", p.Namespace, p.Name)
		}
		if identityErr := validateTargetIdentity(p, deployment.UID, deployment.ResourceVersion); identityErr != nil {
			return "", identityErr
		}
		p.rolloutGeneration = deployment.Generation
		p.rolloutBaselineSet = true

		if targetImage != "" && len(deployment.Spec.Template.Spec.Containers) > 0 {
			deployment.Spec.Template.Spec.Containers[0].Image = targetImage
		}
		if deployment.Spec.Template.Annotations == nil {
			deployment.Spec.Template.Annotations = make(map[string]string)
		}
		deployment.Spec.Template.Annotations["sre.kubebee.com/bumped-at"] = time.Now().UTC().Format(time.RFC3339)

		updated, err := x.client.AppsV1().Deployments(p.Namespace).Update(ctx, deployment, metav1.UpdateOptions{})
		if err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				return "", fmt.Errorf("%w: update deployment %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return "", fmt.Errorf("update deployment %s/%s version bump failed: %w", p.Namespace, p.Name, err)
		}
		p.rolloutGeneration = updated.Generation
		return fmt.Sprintf("Successfully executed version bump for Deployment %s/%s (target image: %s)", p.Namespace, p.Name, targetImage), nil
	}

	if p.Kind == "Pod" {
		options := metav1.DeleteOptions{}
		uid := types.UID(p.TargetUID)
		resourceVersion := p.TargetResourceVersion
		options.Preconditions = &metav1.Preconditions{
			UID:             &uid,
			ResourceVersion: &resourceVersion,
		}
		if err := x.client.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, options); err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				return "", fmt.Errorf("%w: delete pod %s/%s", ErrStalePrecondition, p.Namespace, p.Name)
			}
			return "", fmt.Errorf("delete pod %s/%s failed", p.Namespace, p.Name)
		}
		return fmt.Sprintf("Successfully deleted pod %s/%s to trigger version update rollout", p.Namespace, p.Name), nil
	}

	return fmt.Sprintf("Successfully applied version bump for %s %s/%s", p.Kind, p.Namespace, p.Name), nil
}

func (x *Executor) verifyAgentRemediation(ctx context.Context, p *Proposal) VerificationResult {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
	}

	backoff := verificationInitialBackoff
	var lastResult VerificationResult
	for {
		res, done := x.verifyAgentTargetOnce(ctx, p)
		if done {
			return res
		}
		lastResult = res

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if lastResult.Status == VerificationStatusUnavailable {
				return lastResult
			}
			msg := strings.TrimSpace(lastResult.Message)
			if msg == "" {
				msg = fmt.Sprintf("target %s %s/%s did not converge before verification timeout", p.Kind, p.Namespace, p.Name)
			}
			return failedResult(msg)
		case <-timer.C:
		}
		if backoff < verificationMaximumBackoff {
			backoff *= 2
			if backoff > verificationMaximumBackoff {
				backoff = verificationMaximumBackoff
			}
		}
	}
}

func (x *Executor) verifyAgentTargetOnce(ctx context.Context, p *Proposal) (VerificationResult, bool) {
	kind := strings.ToLower(strings.TrimSpace(p.Kind))
	switch kind {
	case "pod":
		return x.verifyLivePod(ctx, p)
	case "deployment":
		return x.verifyLiveDeployment(ctx, p.Namespace, p.Name)
	case "statefulset":
		return x.verifyLiveStatefulSet(ctx, p.Namespace, p.Name)
	case "daemonset":
		return x.verifyLiveDaemonSet(ctx, p.Namespace, p.Name)
	case "replicaset":
		// When a Deployment rollout replaces a ReplicaSet, the old ReplicaSet scales
		// to 0/0 while the new ReplicaSet rolls out; verify the owning controller first.
		if res, handled, done := x.verifyControllerKey(ctx, p.ControllerKey); handled {
			return res, done
		}
		return x.verifyLiveReplicaSet(ctx, p.Namespace, p.Name)
	case "service":
		return x.verifyLiveService(ctx, p.Namespace, p.Name)
	case "ingress":
		return x.verifyLiveIngress(ctx, p.Namespace, p.Name)
	case "node":
		return x.verifyLiveNode(ctx, p.Name)
	case "persistentvolumeclaim":
		return x.verifyLivePVC(ctx, p.Namespace, p.Name)
	case "job":
		return x.verifyLiveJob(ctx, p.Namespace, p.Name)
	default:
		if res, handled, done := x.verifyControllerKey(ctx, p.ControllerKey); handled {
			return res, done
		}
		return verifiedResult("sandboxed agent remediation completed"), true
	}
}

func (x *Executor) verifyControllerKey(ctx context.Context, controllerKey string) (VerificationResult, bool, bool) {
	parts := strings.Split(strings.TrimSpace(controllerKey), "/")
	if len(parts) != 3 {
		return VerificationResult{}, false, false
	}
	ns, kind, name := parts[0], strings.ToLower(strings.TrimSpace(parts[1])), parts[2]
	if name == "" {
		return VerificationResult{}, false, false
	}
	switch kind {
	case "deployment":
		res, done := x.verifyLiveDeployment(ctx, ns, name)
		return res, true, done
	case "statefulset":
		res, done := x.verifyLiveStatefulSet(ctx, ns, name)
		return res, true, done
	case "daemonset":
		res, done := x.verifyLiveDaemonSet(ctx, ns, name)
		return res, true, done
	case "replicaset":
		res, done := x.verifyLiveReplicaSet(ctx, ns, name)
		return res, true, done
	default:
		return VerificationResult{}, false, false
	}
}

func (x *Executor) verifyLivePod(ctx context.Context, p *Proposal) (VerificationResult, bool) {
	pod, err := x.client.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if res, handled, done := x.verifyControllerKey(ctx, p.ControllerKey); handled {
			return res, done
		}
		return verifiedResult(fmt.Sprintf("pod %s/%s was cleanly removed", p.Namespace, p.Name)), true
	}
	if err != nil {
		return unavailableResult(fmt.Sprintf("verify pod %s/%s failed: %v", p.Namespace, p.Name, err)), false
	}
	if pod.DeletionTimestamp != nil {
		return failedResult(fmt.Sprintf("pod %s/%s is still terminating", p.Namespace, p.Name)), false
	}
	if pod.Status.Phase == corev1.PodSucceeded {
		return verifiedResult(fmt.Sprintf("pod %s/%s completed cleanly", p.Namespace, p.Name)), true
	}
	if pod.Status.Phase != corev1.PodRunning {
		return failedResult(fmt.Sprintf("pod %s/%s phase is %s", p.Namespace, p.Name, pod.Status.Phase)), false
	}
	if unhealthy := findUnhealthyContainer(pod); unhealthy != "" {
		return failedResult(fmt.Sprintf("pod %s/%s unhealthy container: %s", p.Namespace, p.Name, unhealthy)), false
	}
	if !isPodReady(pod) {
		return failedResult(fmt.Sprintf("pod %s/%s containers are not ready yet", p.Namespace, p.Name)), false
	}
	return verifiedResult(fmt.Sprintf("pod %s/%s is running and ready", p.Namespace, p.Name)), true
}

func (x *Executor) verifyLiveDeployment(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	deploy, err := x.client.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("deployment %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify deployment %s/%s failed: %v", namespace, name, err)), false
	}
	desired := int32(1)
	if deploy.Spec.Replicas != nil {
		desired = *deploy.Spec.Replicas
	}
	if deploy.Status.ObservedGeneration < deploy.Generation {
		return failedResult(fmt.Sprintf("deployment %s/%s rollout pending (observedGen=%d < gen=%d)", namespace, name, deploy.Status.ObservedGeneration, deploy.Generation)), false
	}
	if desired == 0 {
		if deploy.Status.Replicas == 0 && deploy.Status.ReadyReplicas == 0 {
			return verifiedResult(fmt.Sprintf("deployment %s/%s scaled to 0 replicas cleanly", namespace, name)), true
		}
		return failedResult(fmt.Sprintf("deployment %s/%s still has %d replicas", namespace, name, deploy.Status.Replicas)), false
	}
	if deploy.Status.UpdatedReplicas < desired || deploy.Status.ReadyReplicas < desired || deploy.Status.AvailableReplicas < desired {
		return failedResult(fmt.Sprintf("deployment %s/%s not converged (updated=%d ready=%d available=%d desired=%d)",
			namespace, name, deploy.Status.UpdatedReplicas, deploy.Status.ReadyReplicas, deploy.Status.AvailableReplicas, desired)), false
	}
	if unhealthy := x.findUnhealthySelectorPod(ctx, namespace, deploy.Spec.Selector); unhealthy != "" {
		return failedResult(fmt.Sprintf("deployment %s/%s has unhealthy pod: %s", namespace, name, unhealthy)), false
	}
	return verifiedResult(fmt.Sprintf("deployment %s/%s converged (%d/%d ready)", namespace, name, deploy.Status.ReadyReplicas, desired)), true
}

func (x *Executor) verifyLiveStatefulSet(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	sts, err := x.client.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("statefulset %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify statefulset %s/%s failed: %v", namespace, name, err)), false
	}
	desired := int32(1)
	if sts.Spec.Replicas != nil {
		desired = *sts.Spec.Replicas
	}
	if sts.Status.ObservedGeneration < sts.Generation {
		return failedResult(fmt.Sprintf("statefulset %s/%s rollout pending", namespace, name)), false
	}
	if sts.Status.ReadyReplicas < desired || sts.Status.UpdatedReplicas < desired {
		return failedResult(fmt.Sprintf("statefulset %s/%s not converged (ready=%d updated=%d desired=%d)",
			namespace, name, sts.Status.ReadyReplicas, sts.Status.UpdatedReplicas, desired)), false
	}
	if unhealthy := x.findUnhealthySelectorPod(ctx, namespace, sts.Spec.Selector); unhealthy != "" {
		return failedResult(fmt.Sprintf("statefulset %s/%s has unhealthy pod: %s", namespace, name, unhealthy)), false
	}
	return verifiedResult(fmt.Sprintf("statefulset %s/%s converged (%d/%d ready)", namespace, name, sts.Status.ReadyReplicas, desired)), true
}

func (x *Executor) verifyLiveDaemonSet(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	ds, err := x.client.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("daemonset %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify daemonset %s/%s failed: %v", namespace, name, err)), false
	}
	if ds.Status.ObservedGeneration < ds.Generation {
		return failedResult(fmt.Sprintf("daemonset %s/%s rollout pending", namespace, name)), false
	}
	if ds.Status.DesiredNumberScheduled == 0 || ds.Status.NumberReady < ds.Status.DesiredNumberScheduled || ds.Status.UpdatedNumberScheduled < ds.Status.DesiredNumberScheduled || ds.Status.NumberUnavailable > 0 {
		return failedResult(fmt.Sprintf("daemonset %s/%s not converged (ready=%d updated=%d desired=%d unavailable=%d)",
			namespace, name, ds.Status.NumberReady, ds.Status.UpdatedNumberScheduled, ds.Status.DesiredNumberScheduled, ds.Status.NumberUnavailable)), false
	}
	return verifiedResult(fmt.Sprintf("daemonset %s/%s converged (%d/%d ready)", namespace, name, ds.Status.NumberReady, ds.Status.DesiredNumberScheduled)), true
}

func (x *Executor) verifyLiveReplicaSet(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	rs, err := x.client.AppsV1().ReplicaSets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("replicaset %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify replicaset %s/%s failed: %v", namespace, name, err)), false
	}
	desired := int32(1)
	if rs.Spec.Replicas != nil {
		desired = *rs.Spec.Replicas
	}
	if rs.Status.ReadyReplicas < desired {
		return failedResult(fmt.Sprintf("replicaset %s/%s ready=%d < desired=%d", namespace, name, rs.Status.ReadyReplicas, desired)), false
	}
	return verifiedResult(fmt.Sprintf("replicaset %s/%s converged (%d/%d ready)", namespace, name, rs.Status.ReadyReplicas, desired)), true
}

func (x *Executor) verifyLiveService(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	svc, err := x.client.CoreV1().Services(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("service %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify service %s/%s failed: %v", namespace, name, err)), false
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName || len(svc.Spec.Selector) == 0 {
		return verifiedResult(fmt.Sprintf("service %s/%s verified", namespace, name)), true
	}

	readyCount := 0
	slices, err := x.client.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: "kubernetes.io/service-name=" + name,
	})
	if err == nil {
		for _, slice := range slices.Items {
			for _, ep := range slice.Endpoints {
				if (ep.Conditions.Ready == nil || *ep.Conditions.Ready) && len(ep.Addresses) > 0 {
					readyCount += len(ep.Addresses)
				}
			}
		}
	}
	if readyCount == 0 {
		if endpoints, epErr := x.client.CoreV1().Endpoints(namespace).Get(ctx, name, metav1.GetOptions{}); epErr == nil {
			for _, subset := range endpoints.Subsets {
				readyCount += len(subset.Addresses)
			}
		}
	}
	if readyCount == 0 {
		return failedResult(fmt.Sprintf("service %s/%s has zero ready endpoints", namespace, name)), false
	}
	return verifiedResult(fmt.Sprintf("service %s/%s has %d ready endpoint(s)", namespace, name, readyCount)), true
}

func (x *Executor) verifyLiveIngress(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	ing, err := x.client.NetworkingV1().Ingresses(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("ingress %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify ingress %s/%s failed: %v", namespace, name, err)), false
	}
	checked := 0
	for _, rule := range ing.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		for _, p := range rule.HTTP.Paths {
			if p.Backend.Service != nil && p.Backend.Service.Name != "" {
				checked++
				if res, ok := x.verifyLiveService(ctx, namespace, p.Backend.Service.Name); !ok {
					return res, false
				}
			}
		}
	}
	return verifiedResult(fmt.Sprintf("ingress %s/%s healthy (%d backend service(s) verified)", namespace, name, checked)), true
}

func (x *Executor) verifyLiveNode(ctx context.Context, name string) (VerificationResult, bool) {
	node, err := x.client.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("node %s not found", name)), false
		}
		return unavailableResult(fmt.Sprintf("verify node %s failed: %v", name, err)), false
	}
	ready := false
	for _, cond := range node.Status.Conditions {
		switch cond.Type {
		case corev1.NodeReady:
			ready = cond.Status == corev1.ConditionTrue
		case corev1.NodeMemoryPressure, corev1.NodeDiskPressure, corev1.NodePIDPressure:
			if cond.Status == corev1.ConditionTrue {
				return failedResult(fmt.Sprintf("node %s has %s=True", name, cond.Type)), false
			}
		}
	}
	if !ready {
		return failedResult(fmt.Sprintf("node %s is not Ready", name)), false
	}
	return verifiedResult(fmt.Sprintf("node %s is Ready", name)), true
}

func (x *Executor) verifyLivePVC(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	pvc, err := x.client.CoreV1().PersistentVolumeClaims(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("pvc %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify pvc %s/%s failed: %v", namespace, name, err)), false
	}
	if pvc.Status.Phase != corev1.ClaimBound {
		return failedResult(fmt.Sprintf("pvc %s/%s phase is %s (want Bound)", namespace, name, pvc.Status.Phase)), false
	}
	return verifiedResult(fmt.Sprintf("pvc %s/%s is Bound", namespace, name)), true
}

func (x *Executor) verifyLiveJob(ctx context.Context, namespace, name string) (VerificationResult, bool) {
	job, err := x.client.BatchV1().Jobs(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return failedResult(fmt.Sprintf("job %s/%s not found", namespace, name)), false
		}
		return unavailableResult(fmt.Sprintf("verify job %s/%s failed: %v", namespace, name, err)), false
	}
	if job.Status.Failed > 0 {
		return failedResult(fmt.Sprintf("job %s/%s has %d failed pod(s)", namespace, name, job.Status.Failed)), false
	}
	if job.Status.Succeeded == 0 {
		return failedResult(fmt.Sprintf("job %s/%s has not succeeded yet", namespace, name)), false
	}
	return verifiedResult(fmt.Sprintf("job %s/%s succeeded", namespace, name)), true
}

func (x *Executor) findUnhealthySelectorPod(ctx context.Context, namespace string, selector *metav1.LabelSelector) string {
	if selector == nil {
		return ""
	}
	sel, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil || sel == nil || sel.Empty() {
		return ""
	}
	pods, err := x.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: sel.String()})
	if err != nil {
		return ""
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if reason := findUnhealthyContainer(pod); reason != "" {
			return fmt.Sprintf("%s (%s)", pod.Name, reason)
		}
	}
	return ""
}

func findUnhealthyContainer(pod *corev1.Pod) string {
	if pod == nil {
		return ""
	}
	checkStatuses := func(statuses []corev1.ContainerStatus) string {
		for _, cs := range statuses {
			if cs.State.Waiting != nil {
				switch cs.State.Waiting.Reason {
				case "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError", "InvalidImageName":
					return fmt.Sprintf("%s: %s", cs.Name, cs.State.Waiting.Reason)
				}
			}
			if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
				return fmt.Sprintf("%s terminated exitCode=%d (%s)", cs.Name, cs.State.Terminated.ExitCode, cs.State.Terminated.Reason)
			}
		}
		return ""
	}
	if reason := checkStatuses(pod.Status.InitContainerStatuses); reason != "" {
		return reason
	}
	return checkStatuses(pod.Status.ContainerStatuses)
}

func isPodReady(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	if len(pod.Status.ContainerStatuses) == 0 {
		return false
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if !cs.Ready {
			return false
		}
	}
	return true
}
