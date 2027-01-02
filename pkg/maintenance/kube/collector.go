// Package kube provides a strictly read-only Kubernetes status collector for
// Auto-Maintenance readiness, Kured lock/reboot state, K3s node versions, and
// stateful dependency health (Vault, Longhorn, CloudNativePG).
//
// This package performs only Get and List requests and never mutates nodes or workloads.
package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/kubebee-com/sre/pkg/maintenance"
	"github.com/kubebee-com/sre/pkg/scanner"
)

const (
	// KuredLockAnnotation is the DaemonSet annotation used by Kured to serialize node reboots.
	KuredLockAnnotation = "weave.works/kured-node-lock"
	// KuredRebootNeededAnnotation marks nodes pending a reboot.
	KuredRebootNeededAnnotation = "weave.works/kured-reboot-needed"
	// KuredRebootTaintKey is the PreferNoSchedule taint applied by Kured during node drain/reboot.
	KuredRebootTaintKey = "weave.works/kured-node-reboot"
	// KubebeeRebootRequiredAnnotation is Kubebee's node annotation for pending OS reboots.
	KubebeeRebootRequiredAnnotation = "sre.kubebee.com/reboot-required"
	// NodeRebootRequiredAnnotation is an alternate node annotation for pending reboots.
	NodeRebootRequiredAnnotation = "node.kubebee.com/reboot-required"

	defaultKuredDaemonSetName = "kured"
	defaultVaultNamespace     = "vault"
	defaultLonghornNamespace  = "longhorn-system"
)

// Options tunes read-only Kubernetes resource discovery namespaces/names.
type Options struct {
	KuredNamespace    string
	KuredDaemonSet    string
	VaultNamespace    string
	LonghornNamespace string
	Now               func() time.Time
}

// Collector implements maintenance.ClusterStatusProvider using strictly
// read-only Kubernetes API operations (Get/List only).
type Collector struct {
	client kubernetes.Interface
	opts   Options
}

// NewCollector builds a read-only Kubernetes maintenance status collector.
func NewCollector(client kubernetes.Interface, opts Options) (*Collector, error) {
	if client == nil {
		return nil, errors.New("kubernetes client is required")
	}
	if strings.TrimSpace(opts.KuredDaemonSet) == "" {
		opts.KuredDaemonSet = defaultKuredDaemonSetName
	}
	if strings.TrimSpace(opts.VaultNamespace) == "" {
		opts.VaultNamespace = defaultVaultNamespace
	}
	if strings.TrimSpace(opts.LonghornNamespace) == "" {
		opts.LonghornNamespace = defaultLonghornNamespace
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Collector{client: client, opts: opts}, nil
}

// CollectClusterStatus performs read-only queries against Kubernetes to build
// a maintenance.ClusterSnapshot.
func (c *Collector) CollectClusterStatus(ctx context.Context) (maintenance.ClusterSnapshot, error) {
	if c == nil || c.client == nil {
		return maintenance.ClusterSnapshot{}, errors.New("kubernetes collector is not initialized")
	}
	now := c.opts.Now().UTC()

	nodeList, err := c.client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return maintenance.ClusterSnapshot{}, fmt.Errorf("list kubernetes nodes: %w", err)
	}

	kuredStatus, err := c.collectKured(ctx)
	if err != nil {
		return maintenance.ClusterSnapshot{}, err
	}

	nodes := make([]maintenance.NodeStatus, 0, len(nodeList.Items))
	for i := range nodeList.Items {
		ns := inspectNode(&nodeList.Items[i], now, kuredStatus.LockHolder)
		if ns.RebootRequired {
			kuredStatus.NodesPendingReboot++
		}
		if ns.RebootInProgress {
			kuredStatus.NodesRebooting++
		}
		if ns.StuckDrain {
			kuredStatus.NodesStuckDraining++
		}
		nodes = append(nodes, ns)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })

	vaultHealth, err := c.collectVaultHealth(ctx)
	if err != nil {
		return maintenance.ClusterSnapshot{}, err
	}
	longhornHealth, err := c.collectLonghornHealth(ctx, nodes)
	if err != nil {
		return maintenance.ClusterSnapshot{}, err
	}
	cnpgHealth, err := c.collectCNPGHealth(ctx)
	if err != nil {
		return maintenance.ClusterSnapshot{}, err
	}

	return maintenance.ClusterSnapshot{
		CollectedAt: now,
		Nodes:       nodes,
		Kured:       kuredStatus,
		Vault:       vaultHealth,
		Longhorn:    longhornHealth,
		CNPG:        cnpgHealth,
	}, nil
}

func (c *Collector) collectKured(ctx context.Context) (maintenance.KuredStatus, error) {
	namespaces := []string{strings.TrimSpace(c.opts.KuredNamespace)}
	if namespaces[0] == "" {
		namespaces = []string{"kube-system", "kured"}
	}

	var ds *appsv1.DaemonSet
	for _, ns := range namespaces {
		candidate, err := c.client.AppsV1().DaemonSets(ns).Get(ctx, c.opts.KuredDaemonSet, metav1.GetOptions{})
		if err == nil {
			ds = candidate
			break
		}
		if !apierrors.IsNotFound(err) {
			return maintenance.KuredStatus{}, fmt.Errorf("read kured daemonset %s/%s: %w", ns, c.opts.KuredDaemonSet, err)
		}
	}
	if ds == nil {
		return maintenance.KuredStatus{DaemonSetPresent: false}, nil
	}

	status := maintenance.KuredStatus{
		DaemonSetPresent:       true,
		DaemonSetNamespace:     ds.Namespace,
		DaemonSetName:          ds.Name,
		DesiredNumberScheduled: ds.Status.DesiredNumberScheduled,
		NumberReady:            ds.Status.NumberReady,
	}

	if rawLock := strings.TrimSpace(ds.Annotations[KuredLockAnnotation]); rawLock != "" {
		var lockPayload struct {
			NodeID    string     `json:"nodeID"`
			Timestamp *time.Time `json:"timestamp"`
		}
		if err := json.Unmarshal([]byte(rawLock), &lockPayload); err == nil && strings.TrimSpace(lockPayload.NodeID) != "" {
			status.Locked = true
			status.LockHolder = strings.TrimSpace(lockPayload.NodeID)
			status.LockTimestamp = lockPayload.Timestamp
		} else {
			status.Locked = true
			status.LockHolder = rawLock
		}
	}
	return status, nil
}

func inspectNode(node *corev1.Node, now time.Time, kuredLockHolder string) maintenance.NodeStatus {
	ready := false
	var pressures []string
	for _, cond := range node.Status.Conditions {
		switch cond.Type {
		case corev1.NodeReady:
			ready = cond.Status == corev1.ConditionTrue
		case corev1.NodeMemoryPressure, corev1.NodeDiskPressure, corev1.NodePIDPressure:
			if cond.Status == corev1.ConditionTrue {
				pressures = append(pressures, string(cond.Type))
			}
		}
	}
	sort.Strings(pressures)

	inMaint, stuckDrain, _, reason := scanner.EvaluateNodeMaintenance(node, now)
	kuredAnn := strings.TrimSpace(node.Annotations[scanner.KuredRebootAnnotation])
	hasKuredTaint := false
	for _, taint := range node.Spec.Taints {
		if taint.Key == KuredRebootTaintKey {
			hasKuredTaint = true
			break
		}
	}
	rebootInProgress := kuredAnn != "" || hasKuredTaint || (kuredLockHolder != "" && kuredLockHolder == node.Name)
	rebootRequired := isRebootRequiredNode(node)
	if rebootInProgress && reason == "" {
		reason = "Kured reboot lock held by node"
	} else if !inMaint && rebootRequired && reason == "" {
		reason = "Node annotated as requiring reboot"
	}

	return maintenance.NodeStatus{
		Name:              node.Name,
		Ready:             ready,
		Unschedulable:     node.Spec.Unschedulable,
		Pressures:         pressures,
		K3sVersion:        strings.TrimSpace(node.Status.NodeInfo.KubeletVersion),
		OSImage:           strings.TrimSpace(node.Status.NodeInfo.OSImage),
		KernelVersion:     strings.TrimSpace(node.Status.NodeInfo.KernelVersion),
		RebootRequired:    rebootRequired,
		RebootInProgress:  rebootInProgress,
		StuckDrain:        stuckDrain,
		MaintenanceReason: reason,
	}
}

func isRebootRequiredNode(node *corev1.Node) bool {
	if node == nil || len(node.Annotations) == 0 {
		return false
	}
	for _, key := range []string{KuredRebootNeededAnnotation, KubebeeRebootRequiredAnnotation, NodeRebootRequiredAnnotation} {
		val := strings.TrimSpace(node.Annotations[key])
		if val == "" {
			continue
		}
		lower := strings.ToLower(val)
		if lower == "false" || lower == "0" || lower == "no" {
			continue
		}
		return true
	}
	return false
}

func (c *Collector) collectVaultHealth(ctx context.Context) (*maintenance.WorkloadHealth, error) {
	pods, err := c.client.CoreV1().Pods(c.opts.VaultNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/name=vault",
	})
	if err != nil {
		return nil, fmt.Errorf("list vault pods: %w", err)
	}
	// Fallback: inspect vault-* server pods if chart omits app.kubernetes.io/name=vault.
	items := pods.Items
	if len(items) == 0 {
		allVaultNS, err := c.client.CoreV1().Pods(c.opts.VaultNamespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list pods in %s: %w", c.opts.VaultNamespace, err)
		}
		for _, p := range allVaultNS.Items {
			if strings.HasPrefix(p.Name, "vault-") && !strings.Contains(p.Name, "agent-injector") {
				items = append(items, p)
			}
		}
	}

	health := &maintenance.WorkloadHealth{}
	for i := range items {
		pod := &items[i]
		if pod.Labels["component"] == "agent-injector" || pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		health.PodsTotal++
		sealed := strings.EqualFold(strings.TrimSpace(pod.Labels["vault-sealed"]), "true")
		if sealed {
			health.SealedCount++
		}
		if podIsReady(pod) && !sealed {
			health.PodsReady++
		}
	}
	if health.SealedCount > 0 {
		health.Detail = fmt.Sprintf("%d/%d Vault pod(s) sealed", health.SealedCount, health.PodsTotal)
	}
	return health, nil
}

func (c *Collector) collectLonghornHealth(ctx context.Context, nodes []maintenance.NodeStatus) (*maintenance.WorkloadHealth, error) {
	pods, err := c.client.CoreV1().Pods(c.opts.LonghornNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list longhorn pods: %w", err)
	}
	health := &maintenance.WorkloadHealth{}
	var notReady []string
	seenInstanceManagerWithNode := false
	seenInstanceManagerNodes := make(map[string]bool)

	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if !isLonghornCorePod(pod) {
			continue
		}
		isIM := isLonghornInstanceManagerPod(pod)
		nodeName := strings.TrimSpace(pod.Spec.NodeName)
		if isIM && nodeName != "" {
			seenInstanceManagerWithNode = true
		}
		// Skip terminal evicted pods so a replaced pod does not permanently
		// block maintenance; if no active replacement exists on the node,
		// missingIMNodes (or PodsTotal==0) still fails closed.
		if isEvictedPod(pod) {
			continue
		}
		health.PodsTotal++
		ready := podIsReady(pod)
		if ready {
			health.PodsReady++
		} else {
			notReady = append(notReady, pod.Name)
		}
		if isIM && nodeName != "" {
			seenInstanceManagerNodes[nodeName] = true
		}
	}

	var missingIMNodes []string
	if seenInstanceManagerWithNode && len(nodes) > 0 {
		for _, n := range nodes {
			if !seenInstanceManagerNodes[n.Name] {
				missingIMNodes = append(missingIMNodes, n.Name)
			}
		}
		if len(missingIMNodes) > 0 {
			sort.Strings(missingIMNodes)
			// Account for nodes lacking any instance-manager pod so gate fails closed.
			health.PodsTotal += len(missingIMNodes)
		}
	}

	var details []string
	if len(notReady) > 0 {
		sort.Strings(notReady)
		details = append(details, fmt.Sprintf("%d/%d Longhorn pods ready; not ready: %s", health.PodsReady, health.PodsTotal, strings.Join(notReady, ", ")))
	}
	if len(missingIMNodes) > 0 {
		details = append(details, fmt.Sprintf("missing ready instance-manager on node(s): %s", strings.Join(missingIMNodes, ", ")))
	}
	if len(details) > 0 {
		health.Detail = strings.Join(details, "; ")
	}
	return health, nil
}

func isLonghornInstanceManagerPod(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(pod.Labels["longhorn.io/component"]), "instance-manager") {
		return true
	}
	return strings.HasPrefix(strings.ToLower(pod.Name), "instance-manager-")
}

func isLonghornCorePod(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	if isLonghornInstanceManagerPod(pod) {
		return true
	}
	app := strings.ToLower(strings.TrimSpace(pod.Labels["app"]))
	switch app {
	case "longhorn-manager", "longhorn-driver-deployer", "longhorn-csi-plugin", "csi-attacher", "csi-provisioner", "csi-resizer", "csi-snapshotter":
		return true
	}
	name := strings.ToLower(pod.Name)
	return strings.HasPrefix(name, "longhorn-manager-") ||
		strings.HasPrefix(name, "longhorn-driver-deployer-") ||
		strings.HasPrefix(name, "longhorn-csi-plugin-")
}

func (c *Collector) collectCNPGHealth(ctx context.Context) (*maintenance.CNPGHealth, error) {
	pods, err := c.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		LabelSelector: "cnpg.io/cluster",
	})
	if err != nil {
		return nil, fmt.Errorf("list cnpg pods: %w", err)
	}

	type clusterAcc struct {
		total      int
		ready      int
		hasPrimary bool
	}
	clusters := make(map[string]*clusterAcc)
	health := &maintenance.CNPGHealth{}

	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase == corev1.PodSucceeded || !isCNPGInstancePod(pod) {
			continue
		}
		clusterName := strings.TrimSpace(pod.Labels["cnpg.io/cluster"])
		if clusterName == "" {
			continue
		}
		key := pod.Namespace + "/" + clusterName
		acc := clusters[key]
		if acc == nil {
			acc = &clusterAcc{}
			clusters[key] = acc
		}
		acc.total++
		health.PodsTotal++
		if podIsReady(pod) {
			acc.ready++
			health.PodsReady++
			role := strings.ToLower(strings.TrimSpace(pod.Labels["cnpg.io/instanceRole"]))
			if role == "" {
				role = strings.ToLower(strings.TrimSpace(pod.Labels["role"]))
			}
			if role == "primary" {
				acc.hasPrimary = true
			}
		}
	}

	health.ClustersTotal = len(clusters)
	for key, acc := range clusters {
		if acc.total > 0 && acc.ready == acc.total && acc.hasPrimary {
			health.ClustersHealthy++
		} else {
			health.UnhealthyClusters = append(health.UnhealthyClusters, key)
		}
	}
	sort.Strings(health.UnhealthyClusters)
	return health, nil
}

func isEvictedPod(pod *corev1.Pod) bool {
	return pod != nil &&
		pod.Status.Phase == corev1.PodFailed &&
		strings.EqualFold(strings.TrimSpace(pod.Status.Reason), "Evicted")
}

func isCNPGInstancePod(pod *corev1.Pod) bool {
	if pod == nil {
		return false
	}
	if strings.TrimSpace(pod.Labels["cnpg.io/jobRole"]) != "" {
		return false
	}
	if podRole := strings.ToLower(strings.TrimSpace(pod.Labels["cnpg.io/podRole"])); podRole != "" && podRole != "instance" {
		return false
	}
	for _, ref := range pod.OwnerReferences {
		if strings.EqualFold(strings.TrimSpace(ref.Kind), "Job") {
			return false
		}
	}
	return true
}

func podIsReady(pod *corev1.Pod) bool {
	if pod == nil || pod.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}
