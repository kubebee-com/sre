package remediation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

type stubAgentRunner struct {
	applyCalls int
	lastReq    agentharness.ApplyRequest
	applyOut   string
	applyErr   error
	onApply    func(agentharness.ApplyRequest)
}

func (s *stubAgentRunner) Config() agentharness.Config {
	return agentharness.Config{Enabled: true, DefaultHarness: agentharness.HarnessCodex}
}

func (s *stubAgentRunner) CreateSolution(context.Context, *scanner.Issue, agentharness.HarnessKind) (*agentharness.Solution, error) {
	return nil, nil
}

func (s *stubAgentRunner) ApplySolution(_ context.Context, req agentharness.ApplyRequest) (string, error) {
	s.applyCalls++
	s.lastReq = req
	if s.onApply != nil {
		s.onApply(req)
	}
	if s.applyErr != nil {
		return "", s.applyErr
	}
	return s.applyOut, nil
}

func TestExecutor_ActionGitOpsPRExecutesViaAgentAndVerifiesLiveTarget(t *testing.T) {
	client := fake.NewSimpleClientset(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "tracing-distributor",
			Namespace:       "tracing",
			Generation:      2,
			UID:             "dep-uid-1",
			ResourceVersion: "10",
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(1),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "tracing"}},
		},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: 2,
			Replicas:           1,
			UpdatedReplicas:    0,
			ReadyReplicas:      0,
			AvailableReplicas:  0,
		},
	})

	runner := &stubAgentRunner{
		applyOut: "Opened PR https://github.com/acme/infra/pull/42 and updated deployment",
		onApply: func(_ agentharness.ApplyRequest) {
			dep, err := client.AppsV1().Deployments("tracing").Get(context.Background(), "tracing-distributor", metav1.GetOptions{})
			if err != nil {
				return
			}
			dep.Status.UpdatedReplicas = 1
			dep.Status.ReadyReplicas = 1
			dep.Status.AvailableReplicas = 1
			_, _ = client.AppsV1().Deployments("tracing").UpdateStatus(context.Background(), dep, metav1.UpdateOptions{})
		},
	}

	exec := NewExecutorWithAgent(client, runner)
	prop := &Proposal{
		ID:         "prop-gitops-1",
		IssueID:    "issue-1",
		Namespace:  "tracing",
		Kind:       "Deployment",
		Name:       "tracing-distributor",
		ApprovedBy: "kevin",
		Diagnosis: &triage.Diagnosis{
			ActionType:      triage.ActionGitOpsPR,
			AgentHarness:    "codex",
			RemediationPlan: "Align containerPort 9095",
			GitOpsPatch:     "apps/tracing/deployment.yaml",
		},
	}

	out, err := exec.Execute(context.Background(), prop)
	if err != nil {
		t.Fatalf("Execute(GitOpsPR) error = %v", err)
	}
	if runner.applyCalls != 1 || !strings.Contains(out, "pull/42") {
		t.Fatalf("expected agent runner execution, calls=%d out=%q", runner.applyCalls, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ver, err := exec.Verify(ctx, prop)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if ver.Status != VerificationStatusVerified {
		t.Fatalf("Verify status = %s (%s), want VERIFIED", ver.Status, ver.Message)
	}
}

func TestExecutor_VerifyAgentRemediationChecksLiveKubernetesState(t *testing.T) {
	t.Run("unhealthy CrashLoop pod fails verification", func(t *testing.T) {
		client := fake.NewSimpleClientset(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "api-bad", Namespace: "prod"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{
						Name:  "api",
						Ready: false,
						State: corev1.ContainerState{
							Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
						},
					},
				},
			},
		})
		exec := NewExecutor(client)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		ver, err := exec.Verify(ctx, &Proposal{
			ID:        "prop-pod-bad",
			Namespace: "prod",
			Kind:      "Pod",
			Name:      "api-bad",
			Diagnosis: &triage.Diagnosis{ActionType: triage.ActionAgentRemediation},
		})
		if err != nil {
			t.Fatalf("Verify error = %v", err)
		}
		if ver.Status != VerificationStatusFailed || !strings.Contains(ver.Message, "CrashLoopBackOff") {
			t.Fatalf("got status=%s msg=%q, want FAILED mentioning CrashLoopBackOff", ver.Status, ver.Message)
		}
	})

	t.Run("deleted pod falls back to ControllerKey Deployment check", func(t *testing.T) {
		client := fake.NewSimpleClientset(&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "payments", Namespace: "prod", Generation: 3},
			Spec:       appsv1.DeploymentSpec{Replicas: int32Ptr(2)},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration: 3,
				Replicas:           2,
				UpdatedReplicas:    2,
				ReadyReplicas:      2,
				AvailableReplicas:  2,
			},
		})
		exec := NewExecutor(client)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		ver, err := exec.Verify(ctx, &Proposal{
			ID:            "prop-pod-replaced",
			Namespace:     "prod",
			Kind:          "Pod",
			Name:          "payments-7d9c8-abc",
			ControllerKey: "prod/Deployment/payments",
			Diagnosis:     &triage.Diagnosis{ActionType: triage.ActionAgentRemediation},
		})
		if err != nil {
			t.Fatalf("Verify error = %v", err)
		}
		if ver.Status != VerificationStatusVerified {
			t.Fatalf("got status=%s (%s), want VERIFIED from parent Deployment", ver.Status, ver.Message)
		}
	})

	t.Run("superseded ReplicaSet verifies parent ControllerKey Deployment", func(t *testing.T) {
		unreadyClient := fake.NewSimpleClientset(
			&appsv1.ReplicaSet{
				ObjectMeta: metav1.ObjectMeta{Name: "fixture-app-845dcc6f9d", Namespace: "sre-fixtures"},
				Spec:       appsv1.ReplicaSetSpec{Replicas: int32Ptr(0)},
				Status:     appsv1.ReplicaSetStatus{Replicas: 0, ReadyReplicas: 0},
			},
			&appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "fixture-app", Namespace: "sre-fixtures", Generation: 2},
				Spec:       appsv1.DeploymentSpec{Replicas: int32Ptr(2)},
				Status: appsv1.DeploymentStatus{
					ObservedGeneration: 2,
					Replicas:           2,
					UpdatedReplicas:    1,
					ReadyReplicas:      1,
					AvailableReplicas:  1,
				},
			},
		)
		exec := NewExecutor(unreadyClient)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		prop := &Proposal{
			ID:            "prop-rs-replaced",
			Namespace:     "sre-fixtures",
			Kind:          "ReplicaSet",
			Name:          "fixture-app-845dcc6f9d",
			ControllerKey: "sre-fixtures/Deployment/fixture-app",
			Diagnosis:     &triage.Diagnosis{ActionType: triage.ActionAgentRemediation},
		}
		ver, err := exec.Verify(ctx, prop)
		if err != nil {
			t.Fatalf("Verify error = %v", err)
		}
		if ver.Status != VerificationStatusFailed {
			t.Fatalf("got status=%s (%s), want FAILED while parent Deployment has 1/2 ready", ver.Status, ver.Message)
		}

		readyClient := fake.NewSimpleClientset(
			&appsv1.ReplicaSet{
				ObjectMeta: metav1.ObjectMeta{Name: "fixture-app-845dcc6f9d", Namespace: "sre-fixtures"},
				Spec:       appsv1.ReplicaSetSpec{Replicas: int32Ptr(0)},
				Status:     appsv1.ReplicaSetStatus{Replicas: 0, ReadyReplicas: 0},
			},
			&appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "fixture-app", Namespace: "sre-fixtures", Generation: 2},
				Spec:       appsv1.DeploymentSpec{Replicas: int32Ptr(2)},
				Status: appsv1.DeploymentStatus{
					ObservedGeneration: 2,
					Replicas:           2,
					UpdatedReplicas:    2,
					ReadyReplicas:      2,
					AvailableReplicas:  2,
				},
			},
		)
		verOK, err := NewExecutor(readyClient).Verify(context.Background(), prop)
		if err != nil {
			t.Fatalf("Verify(ready) error = %v", err)
		}
		if verOK.Status != VerificationStatusVerified {
			t.Fatalf("got status=%s (%s), want VERIFIED once parent Deployment reaches 2/2 ready", verOK.Status, verOK.Message)
		}
	})

	t.Run("service verifies EndpointSlices", func(t *testing.T) {
		readyTrue := true
		client := fake.NewSimpleClientset(
			&corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "distributor", Namespace: "tracing"},
				Spec: corev1.ServiceSpec{
					Selector: map[string]string{"app": "distributor"},
					Ports:    []corev1.ServicePort{{Port: 9095}},
				},
			},
			&discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "distributor-slice",
					Namespace: "tracing",
					Labels:    map[string]string{"kubernetes.io/service-name": "distributor"},
				},
				Endpoints: []discoveryv1.Endpoint{
					{
						Addresses:  []string{"10.42.0.19"},
						Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
					},
				},
			},
		)
		exec := NewExecutor(client)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		ver, err := exec.Verify(ctx, &Proposal{
			ID:        "prop-svc-ok",
			Namespace: "tracing",
			Kind:      "Service",
			Name:      "distributor",
			Diagnosis: &triage.Diagnosis{ActionType: triage.ActionAgentRemediation},
		})
		if err != nil {
			t.Fatalf("Verify error = %v", err)
		}
		if ver.Status != VerificationStatusVerified {
			t.Fatalf("got status=%s (%s), want VERIFIED", ver.Status, ver.Message)
		}
	})

	t.Run("service with zero ready endpoints fails", func(t *testing.T) {
		client := fake.NewSimpleClientset(&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "broken-svc", Namespace: "tracing"},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": "broken"},
				Ports:    []corev1.ServicePort{{Port: 9095}},
			},
		})
		exec := NewExecutor(client)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		ver, err := exec.Verify(ctx, &Proposal{
			ID:        "prop-svc-fail",
			Namespace: "tracing",
			Kind:      "Service",
			Name:      "broken-svc",
			Diagnosis: &triage.Diagnosis{ActionType: triage.ActionAgentRemediation},
		})
		if err != nil {
			t.Fatalf("Verify error = %v", err)
		}
		if ver.Status != VerificationStatusFailed || !strings.Contains(ver.Message, "zero ready endpoints") {
			t.Fatalf("got status=%s (%s), want FAILED mentioning zero ready endpoints", ver.Status, ver.Message)
		}
	})

	t.Run("bare GitOpsPR without harness or patch remains UNVERIFIED", func(t *testing.T) {
		exec := NewExecutor(fake.NewSimpleClientset())
		ver, err := exec.Verify(context.Background(), &Proposal{
			ID:        "prop-manual-gitops",
			Namespace: "default",
			Kind:      "Deployment",
			Name:      "app",
			Diagnosis: &triage.Diagnosis{
				ActionType:      triage.ActionGitOpsPR,
				ProposedCommand: "open PR manually",
			},
		})
		if err != nil {
			t.Fatalf("Verify error = %v", err)
		}
		if ver.Status != VerificationStatusUnverified {
			t.Fatalf("got status=%s, want UNVERIFIED", ver.Status)
		}
	})
}
