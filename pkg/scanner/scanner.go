package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanplan"
)

type slowAnalyzerCacheEntry struct {
	fetchedAt time.Time
	issues    []*Issue
}

type ClusterScanner struct {
	client               kubernetes.Interface
	dynamicMu            sync.RWMutex
	dynamicClient        dynamic.Interface
	cleaner              *PodCleaner
	historyRecordMu      sync.Mutex
	history              HistoryStore
	metrics              MetricsObserver
	custom               *AnalyzerRegistry
	slowAnalyzerInterval time.Duration
	slowCacheMu          sync.RWMutex
	slowCache            map[string]slowAnalyzerCacheEntry
	defaultTimeZoneMu    sync.RWMutex
	defaultTimeZone      *time.Location
	solverNamespaceMu    sync.RWMutex
	solverNamespace      string
	nowFn                func() time.Time
}

// MetricsObserver is intentionally small so scanner callers can provide a
// Prometheus registry or another exporter without coupling scanner to one.
type MetricsObserver interface {
	ObserveScan(error, time.Duration)
	ObserveAnalyzer(string, error, time.Duration)
}

var ErrKubernetesClientUnavailable = errors.New("kubernetes client is unavailable")

func NewClusterScanner(client kubernetes.Interface) *ClusterScanner {
	var slowInterval time.Duration
	if raw := strings.TrimSpace(os.Getenv("SRE_SLOW_ANALYZER_INTERVAL")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			slowInterval = parsed
		}
	}
	var defaultTZ *time.Location
	if raw := strings.TrimSpace(os.Getenv("SRE_CLUSTER_TIMEZONE")); raw != "" {
		if loc, err := time.LoadLocation(raw); err == nil {
			defaultTZ = loc
		}
	}
	solverNS := strings.TrimSpace(os.Getenv("SRE_AGENT_SOLVER_NAMESPACE"))
	if solverNS == "" {
		solverNS = "sre"
	}
	return &ClusterScanner{
		client:               client,
		cleaner:              NewPodCleaner(client),
		custom:               NewAnalyzerRegistry(),
		slowAnalyzerInterval: slowInterval,
		slowCache:            make(map[string]slowAnalyzerCacheEntry),
		defaultTimeZone:      defaultTZ,
		solverNamespace:      solverNS,
		nowFn:                time.Now,
	}
}

// SetDynamicClient configures an optional dynamic Kubernetes client used by
// built-in analyzers to inspect CRD references such as Flux HelmReleases.
func (s *ClusterScanner) SetDynamicClient(client dynamic.Interface) {
	if s == nil {
		return
	}
	s.dynamicMu.Lock()
	s.dynamicClient = client
	s.dynamicMu.Unlock()
}

func (s *ClusterScanner) getDynamicClient() dynamic.Interface {
	if s == nil {
		return nil
	}
	s.dynamicMu.RLock()
	client := s.dynamicClient
	s.dynamicMu.RUnlock()
	return client
}

// SetSolverNamespace configures the namespace where sandbox solver Jobs/Pods run
// so scanner analyzers exclude ephemeral solver self-issues.
func (s *ClusterScanner) SetSolverNamespace(namespace string) {
	if s == nil {
		return
	}
	trimmed := strings.TrimSpace(namespace)
	if trimmed == "" {
		trimmed = "sre"
	}
	s.solverNamespaceMu.Lock()
	s.solverNamespace = trimmed
	s.solverNamespaceMu.Unlock()
}

func (s *ClusterScanner) solverNamespaceName() string {
	if s == nil {
		return "sre"
	}
	s.solverNamespaceMu.RLock()
	ns := s.solverNamespace
	s.solverNamespaceMu.RUnlock()
	if ns == "" {
		return "sre"
	}
	return ns
}

func isSolverSandboxLabels(labelsMap map[string]string) bool {
	if len(labelsMap) == 0 {
		return false
	}
	return labelsMap["app.kubernetes.io/component"] == "sre-agent-sandbox" &&
		labelsMap["app.kubernetes.io/managed-by"] == "kubebee-sre"
}

func (s *ClusterScanner) isSolverSandboxMeta(meta metav1.ObjectMeta) bool {
	if isSolverSandboxLabels(meta.Labels) {
		return true
	}
	return s.isSolverNamedTarget(meta.Namespace, meta.Name)
}

func (s *ClusterScanner) isSolverNamedTarget(namespace, name string) bool {
	return strings.EqualFold(strings.TrimSpace(namespace), s.solverNamespaceName()) &&
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "sre-solver-")
}

// SetDefaultTimeZone configures the fallback IANA time zone for CronJobs that
// do not declare spec.timeZone. An empty string restores container local time.
func (s *ClusterScanner) SetDefaultTimeZone(tz string) error {
	if s == nil {
		return nil
	}
	trimmed := strings.TrimSpace(tz)
	if trimmed == "" {
		s.defaultTimeZoneMu.Lock()
		s.defaultTimeZone = nil
		s.defaultTimeZoneMu.Unlock()
		return nil
	}
	loc, err := time.LoadLocation(trimmed)
	if err != nil {
		return fmt.Errorf("load cluster timezone %q: %w", trimmed, err)
	}
	s.defaultTimeZoneMu.Lock()
	s.defaultTimeZone = loc
	s.defaultTimeZoneMu.Unlock()
	return nil
}

func (s *ClusterScanner) defaultCronLocation() *time.Location {
	if s != nil {
		s.defaultTimeZoneMu.RLock()
		loc := s.defaultTimeZone
		s.defaultTimeZoneMu.RUnlock()
		if loc != nil {
			return loc
		}
	}
	return time.Local
}

func (s *ClusterScanner) currentTime() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *ClusterScanner) SetSlowAnalyzerInterval(interval time.Duration) {
	s.slowCacheMu.Lock()
	s.slowAnalyzerInterval = interval
	s.slowCache = make(map[string]slowAnalyzerCacheEntry)
	s.slowCacheMu.Unlock()
}

func NewClusterScannerWithHistory(client kubernetes.Interface, history HistoryStore) *ClusterScanner {
	scanner := NewClusterScanner(client)
	scanner.history = history
	return scanner
}

func (s *ClusterScanner) SetHistoryStore(history HistoryStore) {
	s.history = history
}

func (s *ClusterScanner) History() HistoryStore {
	return s.history
}

func (s *ClusterScanner) SetMetricsObserver(observer MetricsObserver) {
	s.metrics = observer
}

func (s *ClusterScanner) MetricsObserver() MetricsObserver {
	return s.metrics
}

// RegisterAnalyzer adds an explicit in-process analyzer to future scans.
func (s *ClusterScanner) RegisterAnalyzer(analyzer Analyzer) error {
	if s == nil {
		return ErrAnalyzerInvalid
	}
	if s.custom == nil {
		s.custom = NewAnalyzerRegistry()
	}
	return s.custom.Register(analyzer)
}

func (s *ClusterScanner) UnregisterAnalyzer(name string) error {
	if s == nil || s.custom == nil {
		return ErrAnalyzerNotFound
	}
	return s.custom.Unregister(name)
}

func (s *ClusterScanner) CustomAnalyzers() []Analyzer {
	if s == nil || s.custom == nil {
		return nil
	}
	return s.custom.List()
}

func (s *ClusterScanner) GetPodCleaner() *PodCleaner {
	return s.cleaner
}

// Scan executes all registered analyzers across the target namespace (or all
// namespaces) through the versioned scan-plan contract. Keeping this legacy
// method as a thin adapter ensures REST callers and background scans receive
// the same filters, history, metrics, and error semantics.
func (s *ClusterScanner) Scan(ctx context.Context, namespace string) ([]*Issue, error) {
	plan := scanplan.Default()
	if strings.TrimSpace(namespace) != "" {
		plan.IncludeNamespaces = []string{strings.TrimSpace(namespace)}
	}
	report, err := s.ScanWithPlan(ctx, plan)
	if report == nil {
		return nil, err
	}
	return report.Issues, err
}

func (s *ClusterScanner) enrichIssueTargets(ctx context.Context, issues []*Issue) []*Issue {
	if s == nil || s.client == nil {
		return issues
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, issue := range issues {
		if err := ctx.Err(); err != nil {
			break
		}
		if issue == nil || (issue.TargetUID != "" && issue.TargetResourceVersion != "") {
			continue
		}
		var object metav1.Object
		var err error
		switch issue.Kind {
		case "Pod":
			object, err = s.client.CoreV1().Pods(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "Deployment":
			object, err = s.client.AppsV1().Deployments(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "StatefulSet":
			object, err = s.client.AppsV1().StatefulSets(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "DaemonSet":
			object, err = s.client.AppsV1().DaemonSets(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "ReplicaSet":
			object, err = s.client.AppsV1().ReplicaSets(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "Job":
			object, err = s.client.BatchV1().Jobs(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "CronJob":
			object, err = s.client.BatchV1().CronJobs(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "Service":
			object, err = s.client.CoreV1().Services(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "Ingress":
			object, err = s.client.NetworkingV1().Ingresses(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "NetworkPolicy":
			object, err = s.client.NetworkingV1().NetworkPolicies(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "PersistentVolumeClaim":
			object, err = s.client.CoreV1().PersistentVolumeClaims(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "Node":
			object, err = s.client.CoreV1().Nodes().Get(ctx, issue.Name, metav1.GetOptions{})
		case "HorizontalPodAutoscaler":
			object, err = s.client.AutoscalingV2().HorizontalPodAutoscalers(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		case "PodDisruptionBudget":
			object, err = s.client.PolicyV1().PodDisruptionBudgets(issue.Namespace).Get(ctx, issue.Name, metav1.GetOptions{})
		}
		if err == nil && object != nil {
			issue.TargetUID = string(object.GetUID())
			issue.TargetResourceVersion = object.GetResourceVersion()
		}
	}
	return issues
}

func (s *ClusterScanner) scanPods(ctx context.Context, namespace string) ([]*Issue, error) {
	pods, err := s.client.CoreV1().Pods(namespace).List(ctx, listOptionsForScan(ctx))
	if err != nil {
		return nil, err
	}

	var issues []*Issue
	var enrichmentErrors []error
	for _, pod := range pods.Items {
		// Ignore Succeeded/Completed pods and ephemeral SRE solver sandbox pods.
		if pod.Status.Phase == corev1.PodSucceeded || s.isSolverSandboxMeta(pod.ObjectMeta) {
			continue
		}

		findings := s.analyzePodFindings(&pod)
		if len(findings) == 0 {
			continue
		}
		logs, logErr := s.fetchContainerLogsSnippetWithError(ctx, pod.Namespace, pod.Name, selectPodLogContainer(&pod))
		if logErr != nil && !isIgnorableContainerLogError(logErr) {
			enrichmentErrors = append(enrichmentErrors, fmt.Errorf("read logs for Pod %s/%s: %w", pod.Namespace, pod.Name, logErr))
		}
		events, eventErr := s.fetchPodWarningEventsWithError(ctx, pod.Namespace, pod.Name)
		if eventErr != nil && !apierrors.IsNotFound(eventErr) {
			enrichmentErrors = append(enrichmentErrors, fmt.Errorf("list warning Events for Pod %s/%s: %w", pod.Namespace, pod.Name, eventErr))
		}
		for _, issue := range findings {
			// Enrich with tail logs & warning events
			issue.LogsSnippet = logs
			issue.Events = events
			issue.Parent = podOwnerReference(&pod)
			issues = append(issues, issue)
		}
	}
	return issues, errors.Join(enrichmentErrors...)
}

func (s *ClusterScanner) analyzePod(pod *corev1.Pod) (issue *Issue) {
	defer func() {
		if issue != nil && pod != nil {
			issue.TargetUID = string(pod.UID)
			issue.TargetResourceVersion = pod.ResourceVersion
		}
	}()
	now := time.Now()

	// 1. Check if Pod is Evicted
	if pod.Status.Reason == "Evicted" {
		return &Issue{
			ID:            makeID(pod.Namespace, "Pod", pod.Name, "Evicted"),
			Namespace:     pod.Namespace,
			Kind:          "Pod",
			Name:          pod.Name,
			Severity:      SeverityMedium,
			Category:      CategoryPodEvicted,
			Summary:       fmt.Sprintf("Pod was evicted: %s", pod.Status.Message),
			Details:       fmt.Sprintf("Node evicted pod due to resource constraints. Message: %s", pod.Status.Message),
			FirstObserved: now,
			LastObserved:  now,
		}
	}

	// 2. Check if Pod is Stuck in Terminating
	if pod.DeletionTimestamp != nil {
		if now.Sub(pod.DeletionTimestamp.Time) > 5*time.Minute {
			return &Issue{
				ID:            makeID(pod.Namespace, "Pod", pod.Name, "StuckTerminating"),
				Namespace:     pod.Namespace,
				Kind:          "Pod",
				Name:          pod.Name,
				Severity:      SeverityHigh,
				Category:      CategoryPodStuckTerminating,
				Summary:       "Pod is stuck in Terminating status (> 5 minutes)",
				Details:       fmt.Sprintf("Pod deletion was requested at %s but container runtime/finalizers have not terminated.", pod.DeletionTimestamp.Time.Format(time.RFC3339)),
				FirstObserved: pod.DeletionTimestamp.Time,
				LastObserved:  now,
			}
		}
		return nil
	}

	// 3. Check container statuses
	statuses := append([]corev1.ContainerStatus(nil), pod.Status.ContainerStatuses...)
	statuses = append(statuses, pod.Status.InitContainerStatuses...)
	statuses = append(statuses, pod.Status.EphemeralContainerStatuses...)
	for _, cs := range statuses {
		// Waiting state checks
		if cs.State.Waiting != nil {
			reason := cs.State.Waiting.Reason
			switch reason {
			case "CrashLoopBackOff":
				return &Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, reason),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityCritical,
					Category:      CategoryCrashLoop,
					Summary:       fmt.Sprintf("Container '%s' in pod %s is in CrashLoopBackOff", cs.Name, pod.Name),
					Details:       fmt.Sprintf("Container %s is repeatedly crashing with message: %s", cs.Name, cs.State.Waiting.Message),
					FirstObserved: now,
					LastObserved:  now,
				}
			case "ImagePullBackOff", "ErrImagePull":
				return &Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, reason),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityHigh,
					Category:      CategoryImagePull,
					Summary:       fmt.Sprintf("Failed to pull image '%s' for container '%s'", cs.Image, cs.Name),
					Details:       cs.State.Waiting.Message,
					FirstObserved: now,
					LastObserved:  now,
				}
			case "CreateContainerConfigError", "CreateContainerError":
				return &Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, reason),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityHigh,
					Category:      CategoryContainerConfig,
					Summary:       fmt.Sprintf("Container '%s' failed configuration/setup", cs.Name),
					Details:       cs.State.Waiting.Message,
					FirstObserved: now,
					LastObserved:  now,
				}
			}
		}

		// Terminated state checks (OOMKilled, exit 137)
		if cs.State.Terminated != nil {
			if cs.State.Terminated.Reason == "OOMKilled" || cs.State.Terminated.ExitCode == 137 {
				return &Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, "OOMKilled"),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityCritical,
					Category:      CategoryOOMKilled,
					Summary:       fmt.Sprintf("Container '%s' was OOMKilled (Exit 137)", cs.Name),
					Details:       "Container process exceeded memory limits configured in resource spec and was terminated by Linux kernel OOM killer.",
					FirstObserved: cs.State.Terminated.FinishedAt.Time,
					LastObserved:  now,
				}
			}
		}

		// High restart counts (> 5)
		if cs.RestartCount > 5 {
			return &Issue{
				ID:            makeID(pod.Namespace, "Pod", pod.Name, "HighRestarts"),
				Namespace:     pod.Namespace,
				Kind:          "Pod",
				Name:          pod.Name,
				Severity:      classifyHighRestartSeverity(cs, now),
				Category:      CategoryHighRestarts,
				Summary:       fmt.Sprintf("Container '%s' has restarted %d times", cs.Name, cs.RestartCount),
				Details:       "High container restart frequency indicates workload instability, memory pressure, or liveness probe failures.",
				FirstObserved: now,
				LastObserved:  now,
			}
		}
	}

	// 4. Pending / Unschedulable
	if pod.Status.Phase == corev1.PodPending {
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
				return &Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, "FailedScheduling"),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityHigh,
					Category:      CategoryFailedScheduling,
					Summary:       fmt.Sprintf("Pod is unschedulable: %s", cond.Reason),
					Details:       cond.Message,
					FirstObserved: cond.LastTransitionTime.Time,
					LastObserved:  now,
				}
			}
		}
	}

	// 5. Phase Failed
	if pod.Status.Phase == corev1.PodFailed {
		return &Issue{
			ID:            makeID(pod.Namespace, "Pod", pod.Name, "PodFailed"),
			Namespace:     pod.Namespace,
			Kind:          "Pod",
			Name:          pod.Name,
			Severity:      SeverityHigh,
			Category:      CategoryPodFailed,
			Summary:       fmt.Sprintf("Pod is in Failed phase: %s", pod.Status.Reason),
			Details:       pod.Status.Message,
			FirstObserved: now,
			LastObserved:  now,
		}
	}

	return nil
}

// analyzePodFindings preserves every independent signal on a pod. The legacy
// analyzePod helper remains for callers that only need the highest-priority
// first finding.
func (s *ClusterScanner) analyzePodFindings(pod *corev1.Pod) []*Issue {
	if pod == nil {
		return nil
	}
	now := time.Now().UTC()
	findings := make([]*Issue, 0, 4)
	appendIssue := func(issue *Issue) {
		if issue == nil {
			return
		}
		issue.TargetUID = string(pod.UID)
		issue.TargetResourceVersion = pod.ResourceVersion
		findings = append(findings, issue)
	}

	if pod.Status.Reason == "Evicted" {
		appendIssue(&Issue{
			ID:            makeID(pod.Namespace, "Pod", pod.Name, "Evicted"),
			Namespace:     pod.Namespace,
			Kind:          "Pod",
			Name:          pod.Name,
			Severity:      SeverityMedium,
			Category:      CategoryPodEvicted,
			Summary:       fmt.Sprintf("Pod was evicted: %s", pod.Status.Message),
			Details:       fmt.Sprintf("Node evicted pod due to resource constraints. Message: %s", pod.Status.Message),
			FirstObserved: now,
			LastObserved:  now,
		})
	}
	if pod.DeletionTimestamp != nil {
		if now.Sub(pod.DeletionTimestamp.Time) > 5*time.Minute {
			appendIssue(&Issue{
				ID:            makeID(pod.Namespace, "Pod", pod.Name, "StuckTerminating"),
				Namespace:     pod.Namespace,
				Kind:          "Pod",
				Name:          pod.Name,
				Severity:      SeverityHigh,
				Category:      CategoryPodStuckTerminating,
				Summary:       "Pod is stuck in Terminating status (> 5 minutes)",
				Details:       fmt.Sprintf("Pod deletion was requested at %s but container runtime/finalizers have not terminated.", pod.DeletionTimestamp.Time.Format(time.RFC3339)),
				FirstObserved: pod.DeletionTimestamp.Time,
				LastObserved:  now,
			})
		}
		return findings
	}

	statuses := append(append([]corev1.ContainerStatus(nil), pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...)
	statuses = append(statuses, pod.Status.EphemeralContainerStatuses...)
	for _, status := range statuses {
		containerID := status.Name
		crashLoopReported := false
		if status.State.Waiting != nil {
			switch status.State.Waiting.Reason {
			case "CrashLoopBackOff":
				appendIssue(&Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, "CrashLoop-"+containerID),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityCritical,
					Category:      CategoryCrashLoop,
					Summary:       fmt.Sprintf("Container '%s' in pod %s is in CrashLoopBackOff", containerID, pod.Name),
					Details:       fmt.Sprintf("Container %s is repeatedly crashing with message: %s", containerID, status.State.Waiting.Message),
					FirstObserved: now,
					LastObserved:  now,
				})
				crashLoopReported = true
			case "ImagePullBackOff", "ErrImagePull":
				appendIssue(&Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, "ImagePull-"+containerID),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityHigh,
					Category:      CategoryImagePull,
					Summary:       fmt.Sprintf("Failed to pull image '%s' for container '%s'", status.Image, containerID),
					Details:       status.State.Waiting.Message,
					FirstObserved: now,
					LastObserved:  now,
				})
			case "CreateContainerConfigError", "CreateContainerError":
				appendIssue(&Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, "ContainerConfig-"+containerID),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityHigh,
					Category:      CategoryContainerConfig,
					Summary:       fmt.Sprintf("Container '%s' failed configuration/setup", containerID),
					Details:       status.State.Waiting.Message,
					FirstObserved: now,
					LastObserved:  now,
				})
			}
		}
		if terminated := status.State.Terminated; terminated != nil && (terminated.Reason == "OOMKilled" || terminated.ExitCode == 137) {
			observed := terminated.FinishedAt.Time
			if observed.IsZero() {
				observed = now
			}
			appendIssue(&Issue{
				ID:            makeID(pod.Namespace, "Pod", pod.Name, "OOMKilled-"+containerID),
				Namespace:     pod.Namespace,
				Kind:          "Pod",
				Name:          pod.Name,
				Severity:      SeverityCritical,
				Category:      CategoryOOMKilled,
				Summary:       fmt.Sprintf("Container '%s' was OOMKilled (Exit 137)", containerID),
				Details:       "Container process exceeded memory limits configured in the resource spec and was terminated by the Linux OOM killer.",
				FirstObserved: observed,
				LastObserved:  now,
			})
		}
		if !crashLoopReported && pod.Spec.RestartPolicy == corev1.RestartPolicyAlways && status.RestartCount > 0 {
			if terminated := status.State.Terminated; terminated != nil && terminated.ExitCode != 0 {
				appendIssue(&Issue{
					ID:            makeID(pod.Namespace, "Pod", pod.Name, "CrashLoop-"+containerID),
					Namespace:     pod.Namespace,
					Kind:          "Pod",
					Name:          pod.Name,
					Severity:      SeverityCritical,
					Category:      CategoryCrashLoop,
					Summary:       fmt.Sprintf("Container '%s' in pod %s is repeatedly terminating and restarting", containerID, pod.Name),
					Details:       fmt.Sprintf("Container %s exited with code %d and has restarted %d times under restartPolicy Always.", containerID, terminated.ExitCode, status.RestartCount),
					FirstObserved: now,
					LastObserved:  now,
				})
			}
		}
		if status.RestartCount > 5 {
			appendIssue(&Issue{
				ID:            makeID(pod.Namespace, "Pod", pod.Name, "HighRestarts-"+containerID),
				Namespace:     pod.Namespace,
				Kind:          "Pod",
				Name:          pod.Name,
				Severity:      classifyHighRestartSeverity(status, now),
				Category:      CategoryHighRestarts,
				Summary:       fmt.Sprintf("Container '%s' has restarted %d times", containerID, status.RestartCount),
				Details:       "High container restart frequency indicates workload instability, memory pressure, or liveness probe failures.",
				FirstObserved: now,
				LastObserved:  now,
			})
		}
	}

	if pod.Status.Phase == corev1.PodPending {
		for _, condition := range pod.Status.Conditions {
			if condition.Type != corev1.PodScheduled || condition.Status != corev1.ConditionFalse {
				continue
			}
			observed := condition.LastTransitionTime.Time
			if observed.IsZero() {
				observed = now
			}
			appendIssue(&Issue{
				ID:            makeID(pod.Namespace, "Pod", pod.Name, "FailedScheduling"),
				Namespace:     pod.Namespace,
				Kind:          "Pod",
				Name:          pod.Name,
				Severity:      SeverityHigh,
				Category:      CategoryFailedScheduling,
				Summary:       fmt.Sprintf("Pod is unschedulable: %s", condition.Reason),
				Details:       condition.Message,
				FirstObserved: observed,
				LastObserved:  now,
			})
		}
	}
	if pod.Status.Phase == corev1.PodFailed {
		appendIssue(&Issue{
			ID:            makeID(pod.Namespace, "Pod", pod.Name, "PodFailed"),
			Namespace:     pod.Namespace,
			Kind:          "Pod",
			Name:          pod.Name,
			Severity:      SeverityHigh,
			Category:      CategoryPodFailed,
			Summary:       fmt.Sprintf("Pod is in Failed phase: %s", pod.Status.Reason),
			Details:       pod.Status.Message,
			FirstObserved: now,
			LastObserved:  now,
		})
	}
	return findings
}

func podOwnerReference(pod *corev1.Pod) *ResourceRef {
	if pod == nil || len(pod.OwnerReferences) == 0 {
		return nil
	}
	owner := pod.OwnerReferences[0]
	for _, candidate := range pod.OwnerReferences {
		if candidate.Controller != nil && *candidate.Controller {
			owner = candidate
			break
		}
	}
	return &ResourceRef{Namespace: pod.Namespace, Kind: owner.Kind, Name: owner.Name, UID: string(owner.UID)}
}

const (
	// KuredRebootAnnotation is set by Kured while cordoning, draining, and rebooting a node.
	KuredRebootAnnotation = "weave.works/kured-reboot-in-progress"
	// MaintenanceAnnotation explicitly marks a node as undergoing planned maintenance.
	MaintenanceAnnotation = "sre.kubebee.com/maintenance"
	// KuredActiveMaintenanceWindow suppresses noisy cordon/drain alerts during normal reboots.
	KuredActiveMaintenanceWindow = 30 * time.Minute
	// KuredStuckDrainThreshold flags a Kured drain that has been blocked for too long.
	KuredStuckDrainThreshold = 2 * time.Hour
)

// EvaluateNodeMaintenance determines whether a node is inside an active
// maintenance/Kured reboot window or stuck draining past KuredStuckDrainThreshold.
func EvaluateNodeMaintenance(node *corev1.Node, now time.Time) (inMaintenance bool, stuckDrain bool, elapsed time.Duration, reason string) {
	if node == nil {
		return false, false, 0, ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	if maintVal := strings.TrimSpace(node.Annotations[MaintenanceAnnotation]); maintVal != "" {
		lower := strings.ToLower(maintVal)
		if lower == "true" || lower == "1" || lower == "yes" {
			return true, false, 0, "node annotated with sre.kubebee.com/maintenance"
		}
		if until, err := time.Parse(time.RFC3339, maintVal); err == nil && until.After(now) {
			return true, false, 0, fmt.Sprintf("node maintenance window active until %s", until.UTC().Format(time.RFC3339))
		}
	}
	if kuredVal, ok := node.Annotations[KuredRebootAnnotation]; ok && strings.TrimSpace(kuredVal) != "" {
		startedAt := parseNodeMaintenanceStart(kuredVal, node)
		if !startedAt.IsZero() {
			elapsed = now.Sub(startedAt)
			if elapsed < 0 {
				elapsed = 0
			}
			if elapsed >= KuredStuckDrainThreshold {
				return false, true, elapsed, fmt.Sprintf("Kured reboot/drain in progress for %s", elapsed.Round(time.Minute))
			}
			if elapsed < KuredActiveMaintenanceWindow {
				return true, false, elapsed, fmt.Sprintf("Kured reboot in progress (%s elapsed)", elapsed.Round(time.Minute))
			}
			return false, false, elapsed, fmt.Sprintf("Kured reboot in progress (%s elapsed)", elapsed.Round(time.Minute))
		}
		return true, false, 0, "Kured reboot in progress"
	}
	return false, false, 0, ""
}

func parseNodeMaintenanceStart(annotationVal string, node *corev1.Node) time.Time {
	trimmed := strings.TrimSpace(annotationVal)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			return ts
		}
	}
	if node != nil {
		for _, taint := range node.Spec.Taints {
			if taint.Key == "node.kubernetes.io/unschedulable" && taint.TimeAdded != nil && !taint.TimeAdded.IsZero() {
				return taint.TimeAdded.Time
			}
		}
	}
	return time.Time{}
}

func (s *ClusterScanner) scanNodes(ctx context.Context) ([]*Issue, error) {
	nodes, err := s.client.CoreV1().Nodes().List(ctx, listOptionsForScan(ctx))
	if err != nil {
		return nil, err
	}

	var issues []*Issue
	now := time.Now()

	for _, node := range nodes.Items {
		nodeCopy := node
		inMaintenance, stuckDrain, maintElapsed, maintReason := EvaluateNodeMaintenance(&nodeCopy, now)

		for _, cond := range node.Status.Conditions {
			// Check Ready condition (suppress brief NotReady during <10m active reboot window)
			if cond.Type == corev1.NodeReady && cond.Status != corev1.ConditionTrue {
				if inMaintenance && (maintElapsed == 0 || maintElapsed < 10*time.Minute) {
					continue
				}
				issues = append(issues, &Issue{
					ID:            makeID("", "Node", node.Name, "NodeNotReady"),
					Namespace:     "",
					Kind:          "Node",
					Name:          node.Name,
					Severity:      SeverityCritical,
					Category:      CategoryNodeNotReady,
					Summary:       fmt.Sprintf("Node %s is NotReady (%s)", node.Name, cond.Reason),
					Details:       cond.Message,
					FirstObserved: cond.LastTransitionTime.Time,
					LastObserved:  now,
				})
			}

			// Check Pressure conditions (DiskPressure, MemoryPressure, PIDPressure)
			if (cond.Type == corev1.NodeDiskPressure || cond.Type == corev1.NodeMemoryPressure || cond.Type == corev1.NodePIDPressure) && cond.Status == corev1.ConditionTrue {
				issues = append(issues, &Issue{
					ID:            makeID("", "Node", node.Name, string(cond.Type)),
					Namespace:     "",
					Kind:          "Node",
					Name:          node.Name,
					Severity:      SeverityCritical,
					Category:      CategoryNodePressure,
					Summary:       fmt.Sprintf("Node %s is under %s", node.Name, cond.Type),
					Details:       fmt.Sprintf("Node %s condition %s is True: %s", node.Name, cond.Type, cond.Message),
					FirstObserved: cond.LastTransitionTime.Time,
					LastObserved:  now,
				})
			}

			if cond.Type == corev1.NodeNetworkUnavailable && cond.Status == corev1.ConditionTrue {
				issues = append(issues, &Issue{
					ID:            makeID("", "Node", node.Name, "NetworkUnavailable"),
					Kind:          "Node",
					Name:          node.Name,
					Severity:      SeverityCritical,
					Category:      CategoryNodeNetworkUnavailable,
					Summary:       fmt.Sprintf("Node %s has unavailable network", node.Name),
					Details:       cond.Message,
					FirstObserved: cond.LastTransitionTime.Time,
					LastObserved:  now,
				})
			}
		}
		if stuckDrain {
			issues = append(issues, &Issue{
				ID:            makeID("", "Node", node.Name, "Unschedulable"),
				Kind:          "Node",
				Name:          node.Name,
				Severity:      SeverityHigh,
				Category:      CategoryNodeUnschedulable,
				Summary:       fmt.Sprintf("Node %s stuck in Kured reboot/drain for %s", node.Name, maintElapsed.Round(time.Minute)),
				Details:       fmt.Sprintf("Node %s has %s (%s). A PodDisruptionBudget with DisruptionsAllowed=0 (such as a single-replica PDB) or a stuck pod eviction is likely blocking the node drain.", node.Name, KuredRebootAnnotation, maintReason),
				FirstObserved: now.Add(-maintElapsed),
				LastObserved:  now,
			})
		} else if node.Spec.Unschedulable && !inMaintenance {
			issues = append(issues, &Issue{
				ID:            makeID("", "Node", node.Name, "Unschedulable"),
				Kind:          "Node",
				Name:          node.Name,
				Severity:      SeverityMedium,
				Category:      CategoryNodeUnschedulable,
				Summary:       fmt.Sprintf("Node %s is cordoned", node.Name),
				Details:       "The node is marked unschedulable and will not accept new pods until it is uncordoned.",
				FirstObserved: now,
				LastObserved:  now,
			})
		}
		for _, taint := range node.Spec.Taints {
			if taint.Effect != corev1.TaintEffectNoSchedule && taint.Effect != corev1.TaintEffectNoExecute {
				continue
			}
			if inMaintenance && taint.Key == "node.kubernetes.io/unschedulable" {
				continue
			}
			issues = append(issues, &Issue{
				ID:            makeID("", "Node", node.Name, "Taint-"+taint.Key),
				Kind:          "Node",
				Name:          node.Name,
				Severity:      SeverityLow,
				Category:      CategoryNodeTaint,
				Summary:       fmt.Sprintf("Node %s has a %s taint", node.Name, taint.Effect),
				Details:       fmt.Sprintf("Taint %s=%s:%s may prevent workloads without a matching toleration from scheduling.", taint.Key, taint.Value, taint.Effect),
				FirstObserved: now,
				LastObserved:  now,
			})
		}
	}
	return issues, nil
}

func (s *ClusterScanner) scanPVCs(ctx context.Context, namespace string) ([]*Issue, error) {
	pvcs, err := s.client.CoreV1().PersistentVolumeClaims(namespace).List(ctx, listOptionsForScan(ctx))
	if err != nil {
		return nil, err
	}

	var issues []*Issue
	now := time.Now()

	for _, pvc := range pvcs.Items {
		if pvc.Status.Phase == corev1.ClaimPending {
			issues = append(issues, &Issue{
				ID:            makeID(pvc.Namespace, "PersistentVolumeClaim", pvc.Name, "Pending"),
				Namespace:     pvc.Namespace,
				Kind:          "PersistentVolumeClaim",
				Name:          pvc.Name,
				Severity:      SeverityHigh,
				Category:      CategoryPVCPending,
				Summary:       fmt.Sprintf("PVC %s is stuck in Pending state", pvc.Name),
				Details:       fmt.Sprintf("PVC %s in namespace %s has not bound to any PersistentVolume. Check StorageClass provisioning.", pvc.Name, pvc.Namespace),
				FirstObserved: pvc.CreationTimestamp.Time,
				LastObserved:  now,
			})
		}
		if pvc.Status.Phase == corev1.ClaimLost {
			issues = append(issues, &Issue{
				ID:            makeID(pvc.Namespace, "PersistentVolumeClaim", pvc.Name, "Lost"),
				Namespace:     pvc.Namespace,
				Kind:          "PersistentVolumeClaim",
				Name:          pvc.Name,
				Severity:      SeverityCritical,
				Category:      CategoryPVLost,
				Summary:       fmt.Sprintf("PVC %s is in ClaimLost state", pvc.Name),
				Details:       fmt.Sprintf("PVC %s lost its underlying bound volume.", pvc.Name),
				FirstObserved: pvc.CreationTimestamp.Time,
				LastObserved:  now,
			})
		}
	}
	return issues, nil
}

func (s *ClusterScanner) scanServices(ctx context.Context, namespace string) ([]*Issue, error) {
	scanOptions := listOptionsForScan(ctx)
	svcs, err := s.client.CoreV1().Services(namespace).List(ctx, scanOptions)
	if err != nil {
		return nil, err
	}
	ciliumCfg := s.readCiliumHealthCheckConfig(ctx)
	svcCtx := newServiceScanContext(ctx, s, scanOptions, svcs)

	var issues []*Issue
	var observationErrors []error
	now := time.Now()

	for index := range svcs.Items {
		svc := &svcs.Items[index]
		if svc.Spec.Type == corev1.ServiceTypeExternalName {
			if len(utilvalidation.IsDNS1123Subdomain(svc.Spec.ExternalName)) > 0 {
				issues = append(issues, &Issue{
					ID: makeID(svc.Namespace, "Service", svc.Name, string(CategoryServiceExternalInvalid)), Namespace: svc.Namespace,
					Kind: "Service", Name: svc.Name, TargetUID: string(svc.UID), TargetResourceVersion: svc.ResourceVersion,
					Severity: SeverityHigh, Category: CategoryServiceExternalInvalid,
					Summary:       fmt.Sprintf("Service %s has an invalid ExternalName", svc.Name),
					Details:       fmt.Sprintf("ExternalName %q is not a valid DNS name.", svc.Spec.ExternalName),
					FirstObserved: workloadObservedTime(svc.CreationTimestamp), LastObserved: now,
				})
			}
			continue
		}

		if ciliumCfg.healthCheckNodePortDisabled &&
			(svc.Spec.Type == corev1.ServiceTypeLoadBalancer || svc.Spec.Type == corev1.ServiceTypeNodePort) &&
			svc.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal {
			summary := fmt.Sprintf("Service %s local externalTrafficPolicy healthCheckNodePort is disabled by Cilium config", svc.Name)
			if svc.Spec.HealthCheckNodePort > 0 {
				summary = fmt.Sprintf("Service %s healthCheckNodePort %d is disabled by Cilium CNI config", svc.Name, svc.Spec.HealthCheckNodePort)
			}
			issues = append(issues, &Issue{
				ID: makeID(svc.Namespace, "Service", svc.Name, string(CategoryServiceHealthCheck)+"-CiliumDisabled"), Namespace: svc.Namespace,
				Kind: "Service", Name: svc.Name, TargetUID: string(svc.UID), TargetResourceVersion: svc.ResourceVersion,
				Severity: SeverityCritical, Category: CategoryServiceHealthCheck,
				Summary: summary,
				Details: fmt.Sprintf("Service %s/%s configures type=%s externalTrafficPolicy=Local (healthCheckNodePort=%d), but kube-system/cilium-config sets kube-proxy-replacement=%q and enable-health-check-nodeport=%q. External load balancer health checks cannot succeed on node ports.",
					svc.Namespace, svc.Name, svc.Spec.Type, svc.Spec.HealthCheckNodePort, ciliumCfg.kubeProxyReplacementRaw, ciliumCfg.enableHealthCheckRaw),
				FirstObserved: workloadObservedTime(svc.CreationTimestamp), LastObserved: now,
			})
		}

		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer && len(svc.Status.LoadBalancer.Ingress) == 0 && !svc.CreationTimestamp.IsZero() && now.Sub(svc.CreationTimestamp.Time) > 5*time.Minute {
			issues = append(issues, &Issue{
				ID: makeID(svc.Namespace, "Service", svc.Name, string(CategoryServiceHealthCheck)+"-LBPending"), Namespace: svc.Namespace,
				Kind: "Service", Name: svc.Name, TargetUID: string(svc.UID), TargetResourceVersion: svc.ResourceVersion,
				Severity: SeverityHigh, Category: CategoryServiceHealthCheck,
				Summary:       fmt.Sprintf("LoadBalancer Service %s has no external ingress address", svc.Name),
				Details:       fmt.Sprintf("Service %s/%s has type LoadBalancer and has been waiting for an external ingress IP or hostname for more than 5 minutes.", svc.Namespace, svc.Name),
				FirstObserved: workloadObservedTime(svc.CreationTimestamp), LastObserved: now,
			})
		}

		endpoints, endpointErr := svcCtx.readyEndpoints(svc)
		totalEndpoints, endpointObjectFound, endpointComplete := endpoints.ready, endpoints.found, endpoints.complete
		if endpointErr != nil {
			observationErrors = append(observationErrors, fmt.Errorf("read Service %s/%s endpoints: %w", svc.Namespace, svc.Name, endpointErr))
			issues = append(issues, &Issue{
				ID:            makeID(svc.Namespace, "Service", svc.Name, "EndpointError"),
				Namespace:     svc.Namespace,
				Kind:          "Service",
				Name:          svc.Name,
				Severity:      SeverityHigh,
				Category:      CategoryServiceEndpointError,
				Summary:       fmt.Sprintf("Service %s endpoint state could not be read", svc.Name),
				Details:       "Endpoint and EndpointSlice lookup failed; verify discovery permissions and the service controller.",
				FirstObserved: svc.CreationTimestamp.Time,
				LastObserved:  now,
			})
			continue
		}

		if !endpointComplete {
			observationErrors = append(observationErrors, fmt.Errorf("incomplete EndpointSlice observation for Service %s/%s", svc.Namespace, svc.Name))
		}
		if !endpointComplete && totalEndpoints == 0 {
			issues = append(issues, &Issue{
				ID:            makeID(svc.Namespace, "Service", svc.Name, "EndpointIncomplete"),
				Namespace:     svc.Namespace,
				Kind:          "Service",
				Name:          svc.Name,
				Severity:      SeverityHigh,
				Category:      CategoryServiceEndpointError,
				Summary:       fmt.Sprintf("Service %s endpoint state is incomplete", svc.Name),
				Details:       "EndpointSlice results exceeded the analyzer bound before a ready endpoint was found; retry the scan for a complete observation.",
				FirstObserved: svc.CreationTimestamp.Time,
				LastObserved:  now,
			})
			continue
		}

		if (!endpointObjectFound || totalEndpoints == 0) && !svcCtx.isSingleInstanceCNPGReplicaService(svc) {
			issues = append(issues, &Issue{
				ID:            makeID(svc.Namespace, "Service", svc.Name, "NoEndpoints"),
				Namespace:     svc.Namespace,
				Kind:          "Service",
				Name:          svc.Name,
				Severity:      SeverityHigh,
				Category:      CategoryServiceNoEndpoint,
				Summary:       fmt.Sprintf("Service %s has 0 ready endpoints", svc.Name),
				Details:       svcCtx.noEndpointsDetails(svc),
				FirstObserved: svc.CreationTimestamp.Time,
				LastObserved:  now,
			})
		}

		if mismatch, mismatchErr := s.servicePortMismatchWithError(ctx, svc); mismatchErr != nil {
			return issues, errors.Join(append(observationErrors, mismatchErr)...)
		} else if mismatch != "" {
			issues = append(issues, &Issue{
				ID:            makeID(svc.Namespace, "Service", svc.Name, "PortMismatch-"+mismatch),
				Namespace:     svc.Namespace,
				Kind:          "Service",
				Name:          svc.Name,
				Severity:      SeverityHigh,
				Category:      CategoryServicePortMismatch,
				Summary:       fmt.Sprintf("Service %s target port %s is not declared by matching pods", svc.Name, mismatch),
				Details:       fmt.Sprintf("The Service targetPort %q did not match any declared container port on the selected pods.", mismatch),
				FirstObserved: svc.CreationTimestamp.Time,
				LastObserved:  now,
			})
		}
	}
	return issues, errors.Join(observationErrors...)
}

// CloudNativePG labels the Pods of a cluster and selects them from the
// Services it generates. The read-only (-ro) Service selects replicas only: by
// the "role" label on older operator versions, by cnpg.io/instanceRole on
// current ones.
const (
	cnpgClusterLabel      = "cnpg.io/cluster"
	cnpgInstanceRoleLabel = "cnpg.io/instanceRole"
	cnpgLegacyRoleLabel   = "role"
	cnpgJobRoleLabel      = "cnpg.io/jobRole"
	cnpgReplicaRole       = "replica"
)

const (
	appInstanceLabel = "app.kubernetes.io/instance"

	// maxNoEndpointSiblings bounds the sibling Services named in one finding.
	maxNoEndpointSiblings = 10
)

// Phrases in the Details of a ServiceNoEndpoints finding that a consumer may
// match to tell failing traffic from an orphaned Service. noEndpointsDetails
// builds the Details from these constants, so a match cannot drift from the
// wording.
const (
	// ServiceRoutedByIngressMarker is present when an Ingress routes to the
	// Service, so client traffic is failing.
	ServiceRoutedByIngressMarker = "targeted by Ingress(es)"
	// ServiceLikelyOrphanedMarker is present when no Ingress routes to the
	// Service while a sibling Service has ready endpoints.
	ServiceLikelyOrphanedMarker = "likely orphaned/unreferenced Service"
)

type cachedLookup[T any] struct {
	value T
	err   error
}

// memoize runs fetch once per key. A failure is cached like a result, so a
// denied or timed-out lookup is not repeated for every Service in the scan.
func memoize[T any](cache map[string]cachedLookup[T], key string, fetch func() (T, error)) (T, error) {
	if entry, ok := cache[key]; ok {
		return entry.value, entry.err
	}
	value, err := fetch()
	cache[key] = cachedLookup[T]{value: value, err: err}
	return value, err
}

type serviceEndpointState struct {
	ready    int
	found    bool
	complete bool
}

// serviceScanContext memoizes the cross-resource lookups of one scanServices
// run. A namespace's Services and Ingresses are listed once and each Service's
// endpoints are read once, however many findings refer to them.
type serviceScanContext struct {
	ctx              context.Context
	scanner          *ClusterScanner
	servicesByNS     map[string]cachedLookup[[]*corev1.Service]
	ingressesByNS    map[string]cachedLookup[[]networkingv1.Ingress]
	cnpgInstancePods map[string]cachedLookup[int]
	endpointsBySvc   map[string]cachedLookup[serviceEndpointState]
}

func newServiceScanContext(ctx context.Context, s *ClusterScanner, scanOptions metav1.ListOptions, svcs *corev1.ServiceList) *serviceScanContext {
	sc := &serviceScanContext{
		ctx:              ctx,
		scanner:          s,
		servicesByNS:     make(map[string]cachedLookup[[]*corev1.Service]),
		ingressesByNS:    make(map[string]cachedLookup[[]networkingv1.Ingress]),
		cnpgInstancePods: make(map[string]cachedLookup[int]),
		endpointsBySvc:   make(map[string]cachedLookup[serviceEndpointState]),
	}
	// A complete list taken without plan selectors already holds every Service
	// of the namespaces it covers, so sibling lookups there need no second list.
	if scanOptions.LabelSelector == "" && scanOptions.FieldSelector == "" && svcs.Continue == "" {
		for index := range svcs.Items {
			svc := &svcs.Items[index]
			entry := sc.servicesByNS[svc.Namespace]
			entry.value = append(entry.value, svc)
			sc.servicesByNS[svc.Namespace] = entry
		}
	}
	return sc
}

func (sc *serviceScanContext) readyEndpoints(svc *corev1.Service) (serviceEndpointState, error) {
	return memoize(sc.endpointsBySvc, namespaceKey(svc.Namespace, svc.Name), func() (serviceEndpointState, error) {
		ready, found, complete, err := sc.scanner.serviceReadyEndpoints(sc.ctx, svc)
		return serviceEndpointState{ready: ready, found: found, complete: complete}, err
	})
}

func (sc *serviceScanContext) servicesInNamespace(namespace string) ([]*corev1.Service, error) {
	return memoize(sc.servicesByNS, namespace, func() ([]*corev1.Service, error) {
		list, err := sc.scanner.client.CoreV1().Services(namespace).List(sc.ctx, unscopedDependencyListOptions(sc.ctx))
		if err != nil {
			return nil, err
		}
		services := make([]*corev1.Service, len(list.Items))
		for index := range list.Items {
			services[index] = &list.Items[index]
		}
		return services, nil
	})
}

func (sc *serviceScanContext) ingressesInNamespace(namespace string) ([]networkingv1.Ingress, error) {
	return memoize(sc.ingressesByNS, namespace, func() ([]networkingv1.Ingress, error) {
		list, err := sc.scanner.client.NetworkingV1().Ingresses(namespace).List(sc.ctx, unscopedDependencyListOptions(sc.ctx))
		if err != nil {
			return nil, err
		}
		return list.Items, nil
	})
}

// cnpgReplicaServiceCluster returns the CloudNativePG cluster whose replicas
// the Service selects, as the operator's read-only (-ro) Service does.
func cnpgReplicaServiceCluster(svc *corev1.Service) (string, bool) {
	selector := svc.Spec.Selector
	cluster := selector[cnpgClusterLabel]
	if cluster == "" {
		return "", false
	}
	if selector[cnpgLegacyRoleLabel] != cnpgReplicaRole && selector[cnpgInstanceRoleLabel] != cnpgReplicaRole {
		return "", false
	}
	return cluster, true
}

// cnpgInstancePodCount counts the instance Pods of a CloudNativePG cluster.
// The operator's initdb, join, and similar Job Pods carry the cluster label
// too, but they are not database instances.
func (sc *serviceScanContext) cnpgInstancePodCount(namespace, cluster string) (int, error) {
	return memoize(sc.cnpgInstancePods, namespaceKey(namespace, cluster), func() (int, error) {
		options := unscopedDependencyListOptions(sc.ctx)
		options.LabelSelector = labels.Set{cnpgClusterLabel: cluster}.AsSelector().String()
		pods, err := sc.scanner.client.CoreV1().Pods(namespace).List(sc.ctx, options)
		if err != nil {
			return 0, err
		}
		count := 0
		for index := range pods.Items {
			pod := &pods.Items[index]
			if pod.Status.Phase != corev1.PodSucceeded && pod.Labels[cnpgJobRoleLabel] == "" {
				count++
			}
		}
		return count, nil
	})
}

// isSingleInstanceCNPGReplicaService reports whether svc is the read-only
// Service of a CloudNativePG cluster that runs at most one instance. Such a
// cluster has a primary and no replicas, so its replica Service has no
// endpoints by design. A cluster with two or more instance Pods is expected to
// serve replicas and still alerts, as does one whose Pods cannot be listed.
func (sc *serviceScanContext) isSingleInstanceCNPGReplicaService(svc *corev1.Service) bool {
	cluster, ok := cnpgReplicaServiceCluster(svc)
	if !ok {
		return false
	}
	instances, err := sc.cnpgInstancePodCount(svc.Namespace, cluster)
	return err == nil && instances <= 1
}

func ingressTargetsService(ingress *networkingv1.Ingress, serviceName string) bool {
	if backend := ingress.Spec.DefaultBackend; backend != nil && backend.Service != nil && backend.Service.Name == serviceName {
		return true
	}
	for _, rule := range ingress.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		for _, path := range rule.HTTP.Paths {
			if path.Backend.Service != nil && path.Backend.Service.Name == serviceName {
				return true
			}
		}
	}
	return false
}

// ingressesTargetingService returns the sorted names of the Ingresses in the
// Service's namespace that route to it.
func (sc *serviceScanContext) ingressesTargetingService(svc *corev1.Service) ([]string, error) {
	ingresses, err := sc.ingressesInNamespace(svc.Namespace)
	if err != nil {
		return nil, err
	}
	var names []string
	for index := range ingresses {
		if ingressTargetsService(&ingresses[index], svc.Name) {
			names = append(names, ingresses[index].Name)
		}
	}
	sort.Strings(names)
	return names, nil
}

type readySiblingService struct {
	name  string
	ready int
}

// servicesAreSiblings reports whether two Services of one namespace belong to
// the same application: they share an app.kubernetes.io/instance label, or one
// name extends the other at a hyphen (keycloak and keycloak-keycloak).
func servicesAreSiblings(svc, candidate *corev1.Service) bool {
	if svc.Name == candidate.Name {
		return false
	}
	if instance := svc.Labels[appInstanceLabel]; instance != "" && instance == candidate.Labels[appInstanceLabel] {
		return true
	}
	return strings.HasPrefix(candidate.Name, svc.Name+"-") || strings.HasPrefix(svc.Name, candidate.Name+"-")
}

// readySiblingServices returns, sorted by name, the siblings of svc that have
// ready endpoints. A sibling whose endpoints cannot be read is not known to be
// serving, so it is left out.
func (sc *serviceScanContext) readySiblingServices(svc *corev1.Service) ([]readySiblingService, error) {
	services, err := sc.servicesInNamespace(svc.Namespace)
	if err != nil {
		return nil, err
	}
	var siblings []readySiblingService
	for _, candidate := range services {
		if !servicesAreSiblings(svc, candidate) {
			continue
		}
		if endpoints, endpointErr := sc.readyEndpoints(candidate); endpointErr == nil && endpoints.ready > 0 {
			siblings = append(siblings, readySiblingService{name: candidate.Name, ready: endpoints.ready})
		}
	}
	sort.Slice(siblings, func(i, j int) bool { return siblings[i].name < siblings[j].name })
	return siblings, nil
}

func formatReadySiblings(siblings []readySiblingService) string {
	shown := siblings
	if len(shown) > maxNoEndpointSiblings {
		shown = shown[:maxNoEndpointSiblings]
	}
	formatted := make([]string, 0, len(shown)+1)
	for _, sibling := range shown {
		formatted = append(formatted, fmt.Sprintf("%s (%d ready)", sibling.name, sibling.ready))
	}
	if hidden := len(siblings) - len(shown); hidden > 0 {
		formatted = append(formatted, fmt.Sprintf("+%d more", hidden))
	}
	return strings.Join(formatted, ", ")
}

// noEndpointsDetails explains a ServiceNoEndpoints finding with deterministic
// cross-resource context: whether an Ingress routes to the Service, and which
// sibling Services do have ready endpoints. A notification can then tell
// failing traffic from an orphaned Service that nothing references. A lookup
// that fails is reported as unavailable, never as an absence.
func (sc *serviceScanContext) noEndpointsDetails(svc *corev1.Service) string {
	parts := []string{fmt.Sprintf("Service selector %v matches 0 running, ready pods.", svc.Spec.Selector)}

	ingresses, ingressErr := sc.ingressesTargetingService(svc)
	unrouted := ingressErr == nil && len(ingresses) == 0
	switch {
	case ingressErr != nil:
		parts = append(parts, "Ingress impact: lookup unavailable; active client traffic will fail with 502/connection refused if referenced.")
	case unrouted:
		parts = append(parts, fmt.Sprintf("Ingress impact: no Ingress in namespace %s targets %s.", svc.Namespace, svc.Name))
	default:
		parts = append(parts, fmt.Sprintf("Ingress impact: %s %s; active traffic will fail with 502/connection refused.", ServiceRoutedByIngressMarker, strings.Join(ingresses, ", ")))
	}

	const siblingsPrefix = "Active sibling Service(s) with ready endpoints: "
	siblings, siblingErr := sc.readySiblingServices(svc)
	switch {
	case siblingErr != nil:
		parts = append(parts, siblingsPrefix+"lookup unavailable.")
	case len(siblings) > 0 && unrouted:
		parts = append(parts, fmt.Sprintf("%s%s (%s; verify internal callers before cleanup).", siblingsPrefix, formatReadySiblings(siblings), ServiceLikelyOrphanedMarker))
	case len(siblings) > 0:
		parts = append(parts, siblingsPrefix+formatReadySiblings(siblings)+".")
	case unrouted:
		parts = append(parts, siblingsPrefix+"none (internal callers will fail with connection refused if still referencing it).")
	default:
		parts = append(parts, siblingsPrefix+"none.")
	}
	return strings.Join(parts, " ")
}

type ciliumHealthCheckConfig struct {
	present                     bool
	healthCheckNodePortDisabled bool
	kubeProxyReplacementRaw     string
	enableHealthCheckRaw        string
}

func (s *ClusterScanner) readCiliumHealthCheckConfig(ctx context.Context) ciliumHealthCheckConfig {
	if s == nil || s.client == nil {
		return ciliumHealthCheckConfig{}
	}
	cm, err := s.client.CoreV1().ConfigMaps("kube-system").Get(ctx, "cilium-config", metav1.GetOptions{})
	if err != nil || cm == nil {
		return ciliumHealthCheckConfig{}
	}
	kpr := strings.TrimSpace(cm.Data["kube-proxy-replacement"])
	ehc := strings.TrimSpace(cm.Data["enable-health-check-nodeport"])
	disabled := (strings.EqualFold(kpr, "true") || strings.EqualFold(kpr, "strict")) && strings.EqualFold(ehc, "false")
	return ciliumHealthCheckConfig{
		present:                     true,
		healthCheckNodePortDisabled: disabled,
		kubeProxyReplacementRaw:     kpr,
		enableHealthCheckRaw:        ehc,
	}
}

func (s *ClusterScanner) serviceReadyEndpoints(ctx context.Context, service *corev1.Service) (int, bool, bool, error) {
	slices, err := s.client.DiscoveryV1().EndpointSlices(service.Namespace).List(ctx, endpointSliceListOptions(service))
	if err == nil && slices != nil {
		count := 0
		items := slices.Items
		complete := slices.Continue == ""
		if len(items) > int(maxEndpointSlicesPerService) {
			items = items[:maxEndpointSlicesPerService]
			complete = false
		}
		ownedSliceFound := false
		for _, endpointSlice := range items {
			if endpointSlice.Labels[discoveryv1.LabelServiceName] != service.Name {
				continue
			}
			ownedSliceFound = true
			for _, endpoint := range endpointSlice.Endpoints {
				if endpointSliceEndpointIsReady(endpoint, service.Spec.PublishNotReadyAddresses) {
					count++
				}
			}
		}
		if ownedSliceFound {
			return count, true, complete, nil
		}
		if !complete {
			return 0, true, false, nil
		}
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return 0, false, true, err
	}
	ep, endpointErr := s.client.CoreV1().Endpoints(service.Namespace).Get(ctx, service.Name, metav1.GetOptions{})
	if endpointErr != nil {
		if apierrors.IsNotFound(endpointErr) {
			return 0, false, true, nil
		}
		return 0, false, true, endpointErr
	}
	count := 0
	for _, subset := range ep.Subsets {
		count += len(subset.Addresses)
	}
	return count, true, true, nil
}

func (s *ClusterScanner) servicePortMismatch(ctx context.Context, service *corev1.Service) string {
	mismatch, _ := s.servicePortMismatchWithError(ctx, service)
	return mismatch
}

func (s *ClusterScanner) servicePortMismatchWithError(ctx context.Context, service *corev1.Service) (string, error) {
	if len(service.Spec.Ports) == 0 || len(service.Spec.Selector) == 0 {
		return "", nil
	}
	options := listOptionsForScan(ctx)
	options.FieldSelector = ""
	serviceSelector := labels.SelectorFromSet(service.Spec.Selector)
	if options.LabelSelector == "" {
		options.LabelSelector = serviceSelector.String()
	} else {
		globalSelector, err := labels.Parse(options.LabelSelector)
		if err != nil {
			return "", err
		}
		options.LabelSelector = combineLabelSelectors(serviceSelector.String(), globalSelector.String())
	}
	pods, err := s.client.CoreV1().Pods(service.Namespace).List(ctx, options)
	if err != nil {
		return "", err
	}
	if len(pods.Items) == 0 {
		for _, port := range service.Spec.Ports {
			if port.TargetPort.StrVal != "" && len(utilvalidation.IsDNS1123Label(port.TargetPort.StrVal)) > 0 {
				return port.TargetPort.StrVal, nil
			}
		}
		return "", nil
	}
	for _, port := range service.Spec.Ports {
		target := port.TargetPort
		if target.IntValue() == 0 && target.StrVal == "" {
			target.IntVal = port.Port
		}
		if target.StrVal != "" && len(utilvalidation.IsDNS1123Label(target.StrVal)) > 0 {
			return target.StrVal, nil
		}
		if target.StrVal == "" && (target.IntVal < 1 || target.IntVal > 65535) {
			return fmt.Sprintf("%d", target.IntVal), nil
		}
		declared := false
		matched := false
		for _, pod := range pods.Items {
			for _, container := range append(append([]corev1.Container(nil), pod.Spec.InitContainers...), pod.Spec.Containers...) {
				for _, containerPort := range container.Ports {
					declared = true
					if target.StrVal != "" && containerPort.Name == target.StrVal {
						matched = true
					}
					if target.StrVal == "" && containerPort.ContainerPort == target.IntVal {
						matched = true
					}
				}
			}
		}
		if declared && !matched {
			if target.StrVal != "" {
				return target.StrVal, nil
			}
			return fmt.Sprintf("%d", target.IntVal), nil
		}
	}
	return "", nil
}

func selectPodLogContainer(pod *corev1.Pod) string {
	if pod == nil {
		return ""
	}
	statuses := make([]corev1.ContainerStatus, 0, len(pod.Status.ContainerStatuses)+len(pod.Status.InitContainerStatuses)+len(pod.Status.EphemeralContainerStatuses))
	statuses = append(statuses, pod.Status.ContainerStatuses...)
	statuses = append(statuses, pod.Status.InitContainerStatuses...)
	statuses = append(statuses, pod.Status.EphemeralContainerStatuses...)

	// 1. Prefer containers with active crash or non-zero termination states.
	for _, cs := range statuses {
		if cs.Name == "" {
			continue
		}
		if (cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff") ||
			(cs.State.Terminated != nil && (cs.State.Terminated.ExitCode != 0 || cs.State.Terminated.Reason == "OOMKilled")) ||
			(cs.LastTerminationState.Terminated != nil && (cs.LastTerminationState.Terminated.ExitCode != 0 || cs.LastTerminationState.Terminated.Reason == "OOMKilled")) {
			return cs.Name
		}
	}
	// 2. Otherwise prefer any waiting, non-ready, or restarted container (skipping cleanly completed init containers).
	for _, cs := range statuses {
		if cs.Name == "" {
			continue
		}
		if cs.State.Terminated != nil && cs.State.Terminated.ExitCode == 0 && cs.State.Terminated.Reason != "OOMKilled" {
			continue
		}
		if cs.State.Waiting != nil || !cs.Ready || cs.RestartCount > 0 {
			return cs.Name
		}
	}
	// 3. Fall back to the first declared container so multi-container pods always send ?container=.
	for _, c := range pod.Spec.Containers {
		if c.Name != "" {
			return c.Name
		}
	}
	for _, cs := range statuses {
		if cs.Name != "" {
			return cs.Name
		}
	}
	for _, c := range pod.Spec.InitContainers {
		if c.Name != "" {
			return c.Name
		}
	}
	return ""
}

func (s *ClusterScanner) fetchPodLogsSnippet(ctx context.Context, namespace, name string) string {
	logs, _ := s.fetchPodLogsSnippetWithError(ctx, namespace, name)
	return logs
}

func (s *ClusterScanner) fetchPodLogsSnippetWithError(ctx context.Context, namespace, name string) (string, error) {
	return s.fetchContainerLogsSnippetWithError(ctx, namespace, name, "")
}

func (s *ClusterScanner) fetchContainerLogsSnippetWithError(ctx context.Context, namespace, name, container string) (string, error) {
	const maxPodLogBytes = 32 * 1024
	tailLines := int64(30)
	if s == nil || s.client == nil {
		return "", ErrKubernetesClientUnavailable
	}
	var retrievalErrors []error
	for _, previous := range []bool{true, false} {
		stream, err := s.client.CoreV1().Pods(namespace).GetLogs(name, &corev1.PodLogOptions{
			Container: container,
			TailLines: &tailLines,
			Previous:  previous,
		}).Stream(ctx)
		if err != nil {
			if !isIgnorableContainerLogError(err) {
				retrievalErrors = append(retrievalErrors, err)
			}
			continue
		}
		buf := new(bytes.Buffer)
		_, readErr := io.Copy(buf, io.LimitReader(stream, maxPodLogBytes))
		_ = stream.Close()
		if readErr != nil {
			retrievalErrors = append(retrievalErrors, readErr)
		}
		logs := sanitizer.SanitizeText(buf.String())
		if logs != "" {
			return logs, errors.Join(retrievalErrors...)
		}
	}
	return "", errors.Join(retrievalErrors...)
}

func (s *ClusterScanner) fetchPodWarningEvents(ctx context.Context, namespace, name string) []string {
	events, _ := s.fetchPodWarningEventsWithError(ctx, namespace, name)
	return events
}

func (s *ClusterScanner) fetchPodWarningEventsWithError(ctx context.Context, namespace, name string) ([]string, error) {
	options := listOptionsForScan(ctx)
	options.FieldSelector = fmt.Sprintf("involvedObject.name=%s,type=Warning", name)
	events, err := s.client.CoreV1().Events(namespace).List(ctx, options)
	if err != nil {
		return nil, err
	}

	results := make([]string, 0, len(events.Items))
	for _, e := range events.Items {
		results = append(results, sanitizer.SanitizeText(fmt.Sprintf("[%s] %s: %s", e.Reason, e.Source.Component, e.Message)))
	}
	sort.Strings(results)
	return results, nil
}

func (s *ClusterScanner) scanWarningEvents(ctx context.Context, namespace string) ([]*Issue, error) {
	options := listOptionsForScan(ctx)
	options.FieldSelector = "type=Warning"
	events, err := s.client.CoreV1().Events(namespace).List(ctx, options)
	if err != nil {
		return nil, err
	}
	type eventKey struct {
		namespace string
		kind      string
		name      string
		reason    string
	}
	grouped := make(map[eventKey]*Issue)
	order := make([]eventKey, 0)
	for index := range events.Items {
		event := &events.Items[index]
		if event.Type != corev1.EventTypeWarning {
			continue
		}
		kind := strings.TrimSpace(event.InvolvedObject.Kind)
		if kind == "" {
			kind = "Event"
		}
		name := strings.TrimSpace(event.InvolvedObject.Name)
		if name == "" {
			name = event.Name
		}
		if s.isSolverNamedTarget(event.Namespace, name) {
			continue
		}
		reason := strings.TrimSpace(event.Reason)
		if reason == "" {
			reason = "Warning"
		}
		message := strings.TrimSpace(event.Message)
		if message == "" {
			message = "warning event reported without a message"
		}
		evidence := boundIssueText(fmt.Sprintf("[%s] %s", reason, message), maxIssueDetailsBytes)
		observed := warningEventTime(event)

		k := eventKey{namespace: event.Namespace, kind: kind, name: name, reason: reason}
		existing, ok := grouped[k]
		if !ok {
			issue := &Issue{
				ID:                    makeID(event.Namespace, kind, name, "WarningEvent-"+reason),
				Namespace:             event.Namespace,
				Kind:                  kind,
				Name:                  name,
				TargetUID:             string(event.InvolvedObject.UID),
				TargetResourceVersion: event.ResourceVersion,
				Severity:              SeverityMedium,
				Category:              CategoryWarningEvent,
				Summary:               fmt.Sprintf("Warning event %s for %s %s", reason, kind, name),
				Details:               evidence,
				Events:                []string{evidence},
				FirstObserved:         observed,
				LastObserved:          observed,
			}
			grouped[k] = issue
			order = append(order, k)
		} else {
			if observed.Before(existing.FirstObserved) && !observed.IsZero() {
				existing.FirstObserved = observed
			}
			if observed.After(existing.LastObserved) {
				existing.LastObserved = observed
				existing.Details = evidence
				if event.ResourceVersion != "" {
					existing.TargetResourceVersion = event.ResourceVersion
				}
			}
			foundEvidence := false
			for _, e := range existing.Events {
				if e == evidence {
					foundEvidence = true
					break
				}
			}
			if !foundEvidence && len(existing.Events) < maxIssueEventCount {
				existing.Events = append(existing.Events, evidence)
			}
		}
	}
	issues := make([]*Issue, 0, len(order))
	for _, k := range order {
		issues = append(issues, grouped[k])
	}
	sort.SliceStable(issues, func(i, j int) bool { return issueLess(issues[i], issues[j]) })
	return issues, nil
}

func warningEventTime(event *corev1.Event) time.Time {
	if event == nil {
		return time.Now().UTC()
	}
	for _, value := range []time.Time{event.EventTime.Time, event.LastTimestamp.Time, event.FirstTimestamp.Time, event.CreationTimestamp.Time} {
		if !value.IsZero() {
			return value
		}
	}
	return time.Now().UTC()
}

func generateIssueID(namespace, kind, name, discriminator string) string {
	return makeID(namespace, kind, name, discriminator)
}

func GenerateIssueID(namespace, kind, name, discriminator string) string {
	return generateIssueID(namespace, kind, name, discriminator)
}

func makeID(namespace, kind, name, reason string) string {
	raw := fmt.Sprintf("%s:%s:%s:%s", namespace, kind, name, reason)
	hash := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%s-%s-%x", strings.ToLower(kind), strings.ToLower(name), hash[:4])
}

// classifyHighRestartSeverity downgrades stale (>24h) historical restarts on currently
// ready containers to MEDIUM so old restart counters remain visible without
// generating continuous HIGH Alertmanager pages.
func classifyHighRestartSeverity(cs corev1.ContainerStatus, now time.Time) Severity {
	if cs.Ready {
		if cs.LastTerminationState.Terminated != nil {
			finished := cs.LastTerminationState.Terminated.FinishedAt.Time
			if !finished.IsZero() && now.Sub(finished) > 24*time.Hour {
				return SeverityMedium
			}
		} else if cs.State.Running != nil {
			started := cs.State.Running.StartedAt.Time
			if !started.IsZero() && now.Sub(started) > 24*time.Hour {
				return SeverityMedium
			}
		}
	}
	return SeverityHigh
}
