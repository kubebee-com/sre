package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/kubebee-com/sre/pkg/maintenance"
	"github.com/kubebee-com/sre/pkg/scanner"
)

func TestCollectorReadsClusterStateStrictlyReadOnlyOverRealKubeClient(t *testing.T) {
	now := time.Date(2027, 1, 2, 18, 30, 0, 0, time.UTC)
	lockTime := now.Add(-10 * time.Minute)
	stuckTime := now.Add(-3 * time.Hour)

	nodesList := corev1.NodeList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
		Items: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name: "sjc-1-1",
					Annotations: map[string]string{
						KubebeeRebootRequiredAnnotation: "true",
					},
				},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{
						{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
					},
					NodeInfo: corev1.NodeSystemInfo{
						KubeletVersion: "v1.35.6+k3s1",
						OSImage:        "Ubuntu 24.04.1 LTS",
						KernelVersion:  "6.8.0-49-generic",
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name: "sjc-1-2",
					Annotations: map[string]string{
						scanner.KuredRebootAnnotation: stuckTime.Format(time.RFC3339),
					},
				},
				Spec: corev1.NodeSpec{Unschedulable: true},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{
						{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
						{Type: corev1.NodeDiskPressure, Status: corev1.ConditionTrue},
					},
					NodeInfo: corev1.NodeSystemInfo{
						KubeletVersion: "v1.35.5+k3s1",
					},
				},
			},
		},
	}

	lockJSON, _ := json.Marshal(map[string]any{
		"nodeID":    "sjc-1-2",
		"timestamp": lockTime.Format(time.RFC3339),
	})
	kuredDS := appsv1.DaemonSet{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DaemonSet"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        "kured",
			Namespace:   "kube-system",
			Annotations: map[string]string{KuredLockAnnotation: string(lockJSON)},
		},
		Status: appsv1.DaemonSetStatus{
			DesiredNumberScheduled: 2,
			NumberReady:            2,
		},
	}

	vaultPods := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "vault-0",
					Namespace: "vault",
					Labels:    map[string]string{"app.kubernetes.io/name": "vault", "vault-sealed": "true"},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
				},
			},
		},
	}

	longhornPods := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "longhorn-manager-abc",
					Namespace: "longhorn-system",
					Labels:    map[string]string{"app": "longhorn-manager"},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "longhorn-driver-deployer-xyz",
					Namespace: "longhorn-system",
					Labels:    map[string]string{"app": "longhorn-driver-deployer"},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
		},
	}

	cnpgPods := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "keycloak-db-1",
					Namespace: "keycloak",
					Labels:    map[string]string{"cnpg.io/cluster": "keycloak-db", "cnpg.io/instanceRole": "primary"},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "keycloak-db-2",
					Namespace: "keycloak",
					Labels:    map[string]string{"cnpg.io/cluster": "keycloak-db", "cnpg.io/instanceRole": "replica"},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			},
		},
	}

	var (
		mu             sync.Mutex
		nonGetRequests []string
		requestCount   int
	)
	kubeAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestCount++
		if r.Method != http.MethodGet {
			nonGetRequests = append(nonGetRequests, r.Method+" "+r.URL.Path)
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(nodesList)
		case "/apis/apps/v1/namespaces/kube-system/daemonsets/kured":
			_ = json.NewEncoder(w).Encode(kuredDS)
		case "/api/v1/namespaces/vault/pods":
			_ = json.NewEncoder(w).Encode(vaultPods)
		case "/api/v1/namespaces/longhorn-system/pods":
			_ = json.NewEncoder(w).Encode(longhornPods)
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(cnpgPods)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeAPI.Close()

	client, err := kubernetes.NewForConfig(&rest.Config{
		Host: kubeAPI.URL,
	})
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig() error = %v", err)
	}

	collector, err := NewCollector(client, Options{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCollector() error = %v", err)
	}

	snap, err := collector.CollectClusterStatus(context.Background())
	if err != nil {
		t.Fatalf("CollectClusterStatus() error = %v", err)
	}

	mu.Lock()
	if len(nonGetRequests) > 0 {
		t.Fatalf("collector issued non-GET write requests: %v", nonGetRequests)
	}
	if requestCount < 5 {
		t.Fatalf("expected at least 5 read-only Kubernetes GET calls, got %d", requestCount)
	}
	mu.Unlock()

	if len(snap.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(snap.Nodes))
	}
	if !snap.Nodes[0].RebootRequired || snap.Nodes[0].K3sVersion != "v1.35.6+k3s1" {
		t.Fatalf("unexpected sjc-1-1 node snapshot: %+v", snap.Nodes[0])
	}
	if !snap.Nodes[1].RebootInProgress || !snap.Nodes[1].StuckDrain || len(snap.Nodes[1].Pressures) != 1 {
		t.Fatalf("unexpected sjc-1-2 node snapshot: %+v", snap.Nodes[1])
	}
	if !snap.Kured.DaemonSetPresent || !snap.Kured.Locked || snap.Kured.LockHolder != "sjc-1-2" {
		t.Fatalf("unexpected kured snapshot: %+v", snap.Kured)
	}
	if snap.Kured.NodesPendingReboot != 1 || snap.Kured.NodesRebooting != 1 || snap.Kured.NodesStuckDraining != 1 {
		t.Fatalf("unexpected kured node counters: %+v", snap.Kured)
	}
	if snap.Vault == nil || snap.Vault.SealedCount != 1 || snap.Vault.PodsReady != 0 {
		t.Fatalf("expected sealed Vault pod detected, got %+v", snap.Vault)
	}
	if snap.Longhorn == nil || snap.Longhorn.PodsTotal != 2 || snap.Longhorn.PodsReady != 2 {
		t.Fatalf("expected 2/2 ready Longhorn pods, got %+v", snap.Longhorn)
	}
	if snap.CNPG == nil || snap.CNPG.ClustersTotal != 1 || snap.CNPG.ClustersHealthy != 1 {
		t.Fatalf("expected 1/1 healthy CNPG cluster, got %+v", snap.CNPG)
	}

	// End-to-end evaluation with maintenance.Service
	svc := &maintenance.Service{
		Cluster: collector,
		Now:     func() time.Time { return now },
	}
	status, err := svc.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("svc.GetStatus() error = %v", err)
	}
	if status.Readiness.ReadyForMaintenance || status.Readiness.Status != maintenance.ReadinessBlocked {
		t.Fatalf("expected blocked maintenance status due to sealed Vault + stuck drain + DiskPressure, got %+v", status.Readiness)
	}
	if !status.K3s.VersionSkew || status.K3s.MinVersion != "v1.35.5+k3s1" || status.K3s.MaxVersion != "v1.35.6+k3s1" {
		t.Fatalf("expected K3s version skew detected from live nodes, got %+v", status.K3s)
	}
}
