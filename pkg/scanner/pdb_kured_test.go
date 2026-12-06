package scanner

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestScanPDBsDetectsSingleInstanceDrainBlockers(t *testing.T) {
	client := fake.NewSimpleClientset(
		// Single-replica healthy PDB blocking drains (e.g. ohc-pg-primary) -> MUST detect
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Name: "ohc-pg-primary", Namespace: "ohc"},
			Status: policyv1.PodDisruptionBudgetStatus{
				ExpectedPods:       1,
				CurrentHealthy:     1,
				DesiredHealthy:     1,
				DisruptionsAllowed: 0,
			},
		},
		// Longhorn per-node instance-manager PDB -> MUST exclude
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Name: "instance-manager-abc123", Namespace: "longhorn-system"},
			Status: policyv1.PodDisruptionBudgetStatus{
				ExpectedPods:       1,
				CurrentHealthy:     1,
				DesiredHealthy:     1,
				DisruptionsAllowed: 0,
			},
		},
		// Explicitly opted-out PDB -> MUST exclude
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "optout-pdb",
				Namespace:   "apps",
				Annotations: map[string]string{"sre.kubebee.com/ignore-pdb-drain-check": "true"},
			},
			Status: policyv1.PodDisruptionBudgetStatus{
				ExpectedPods:       1,
				CurrentHealthy:     1,
				DesiredHealthy:     1,
				DisruptionsAllowed: 0,
			},
		},
		// Healthy multi-replica PDB allowing disruptions -> MUST NOT flag
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Name: "healthy-ha", Namespace: "apps"},
			Status: policyv1.PodDisruptionBudgetStatus{
				ExpectedPods:       2,
				CurrentHealthy:     2,
				DesiredHealthy:     1,
				DisruptionsAllowed: 1,
			},
		},
	)

	sc := NewClusterScanner(client)
	issues, err := sc.scanPDBs(context.Background(), "")
	if err != nil {
		t.Fatalf("scanPDBs() error = %v", err)
	}
	if len(issues) != 1 {
		t.Fatalf("expected exactly 1 PDB issue, got %d: %+v", len(issues), issues)
	}
	if issues[0].Namespace != "ohc" || issues[0].Name != "ohc-pg-primary" {
		t.Fatalf("unexpected PDB issue target: %s/%s", issues[0].Namespace, issues[0].Name)
	}
	if !strings.Contains(issues[0].Summary, "Single-replica PDB") {
		t.Fatalf("expected single-replica summary, got %q", issues[0].Summary)
	}
}

func TestScanNodesKuredMaintenanceWindowAndStuckDrain(t *testing.T) {
	now := time.Now().UTC()
	recentKured := now.Add(-10 * time.Minute).Format(time.RFC3339)
	stuckKured := now.Add(-3 * time.Hour).Format(time.RFC3339)

	client := fake.NewSimpleClientset(
		// Active Kured reboot (10m elapsed) -> suppress NodeUnschedulable & unschedulable taint noise
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "node-active-kured",
				Annotations: map[string]string{KuredRebootAnnotation: recentKured},
			},
			Spec: corev1.NodeSpec{
				Unschedulable: true,
				Taints: []corev1.Taint{
					{Key: "node.kubernetes.io/unschedulable", Effect: corev1.TaintEffectNoSchedule},
				},
			},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
		// Explicit maintenance annotation -> suppress NodeUnschedulable
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "node-maint",
				Annotations: map[string]string{MaintenanceAnnotation: "true"},
			},
			Spec: corev1.NodeSpec{Unschedulable: true},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
		// Stuck Kured drain (>2h) -> flag HIGH severity stuck drain mentioning PDB
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "node-stuck-kured",
				Annotations: map[string]string{KuredRebootAnnotation: stuckKured},
			},
			Spec: corev1.NodeSpec{Unschedulable: true},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
	)

	sc := NewClusterScanner(client)
	issues, err := sc.scanNodes(context.Background())
	if err != nil {
		t.Fatalf("scanNodes() error = %v", err)
	}
	if len(issues) != 1 {
		t.Fatalf("expected exactly 1 issue (stuck Kured drain), got %d: %+v", len(issues), issues)
	}
	if issues[0].Name != "node-stuck-kured" || issues[0].Severity != SeverityHigh {
		t.Fatalf("expected HIGH issue for node-stuck-kured, got name=%s sev=%s", issues[0].Name, issues[0].Severity)
	}
	if !strings.Contains(issues[0].Details, "PodDisruptionBudget") {
		t.Fatalf("expected stuck drain details to mention PDB, got %q", issues[0].Details)
	}
}
