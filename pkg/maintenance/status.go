package maintenance

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	GateStatusPass     = "pass"
	GateStatusFail     = "fail"
	GateStatusDisabled = "disabled"
	GateStatusUnknown  = "unknown"

	ReadinessReady    = "ready"
	ReadinessBlocked  = "blocked"
	ReadinessDegraded = "degraded"

	SourceOK           = "ok"
	SourceUnavailable  = "unavailable"
	SourceUnconfigured = "unconfigured"
)

// ClusterStatusProvider reads strictly read-only cluster maintenance telemetry.
type ClusterStatusProvider interface {
	CollectClusterStatus(ctx context.Context) (ClusterSnapshot, error)
}

// AlertProvider reads active alerts from Alertmanager or an equivalent source.
type AlertProvider interface {
	ListActiveAlerts(ctx context.Context) ([]ActiveAlert, error)
}

// K3sReleaseProvider discovers the latest available K3s version for a channel.
type K3sReleaseProvider interface {
	LatestRelease(ctx context.Context, currentVersion, channel string) (K3sReleaseInfo, error)
}

// ClusterSnapshot captures read-only Kubernetes node, Kured, and stateful
// dependency health collected from the cluster.
type ClusterSnapshot struct {
	CollectedAt time.Time       `json:"collected_at"`
	Nodes       []NodeStatus    `json:"nodes"`
	Kured       KuredStatus     `json:"kured"`
	Vault       *WorkloadHealth `json:"vault,omitempty"`
	Longhorn    *WorkloadHealth `json:"longhorn,omitempty"`
	CNPG        *CNPGHealth     `json:"cnpg,omitempty"`
}

// WorkloadHealth summarizes pod health for a stateful dependency.
type WorkloadHealth struct {
	PodsTotal   int    `json:"pods_total"`
	PodsReady   int    `json:"pods_ready"`
	SealedCount int    `json:"sealed_count,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// CNPGHealth summarizes CloudNativePG cluster and instance health.
type CNPGHealth struct {
	ClustersTotal     int      `json:"clusters_total"`
	ClustersHealthy   int      `json:"clusters_healthy"`
	UnhealthyClusters []string `json:"unhealthy_clusters,omitempty"`
	PodsTotal         int      `json:"pods_total"`
	PodsReady         int      `json:"pods_ready"`
	Detail            string   `json:"detail,omitempty"`
}

// NodeStatus reports read-only maintenance and K3s version details for one node.
type NodeStatus struct {
	Name              string   `json:"name"`
	Ready             bool     `json:"ready"`
	Unschedulable     bool     `json:"unschedulable"`
	Pressures         []string `json:"pressures,omitempty"`
	K3sVersion        string   `json:"k3s_version"`
	OSImage           string   `json:"os_image,omitempty"`
	KernelVersion     string   `json:"kernel_version,omitempty"`
	RebootRequired    bool     `json:"reboot_required"`
	RebootInProgress  bool     `json:"reboot_in_progress"`
	StuckDrain        bool     `json:"stuck_drain"`
	MaintenanceReason string   `json:"maintenance_reason,omitempty"`
}

// KuredStatus reports read-only Kured DaemonSet health and lock state.
type KuredStatus struct {
	DaemonSetPresent       bool       `json:"daemonset_present"`
	DaemonSetNamespace     string     `json:"daemonset_namespace,omitempty"`
	DaemonSetName          string     `json:"daemonset_name,omitempty"`
	DesiredNumberScheduled int32      `json:"desired_number_scheduled"`
	NumberReady            int32      `json:"number_ready"`
	Locked                 bool       `json:"locked"`
	LockHolder             string     `json:"lock_holder,omitempty"`
	LockTimestamp          *time.Time `json:"lock_timestamp,omitempty"`
	NodesPendingReboot     int        `json:"nodes_pending_reboot"`
	NodesRebooting         int        `json:"nodes_rebooting"`
	NodesStuckDraining     int        `json:"nodes_stuck_draining"`
}

// ActiveAlert represents a firing alert returned by Alertmanager.
type ActiveAlert struct {
	Name         string            `json:"name"`
	Severity     string            `json:"severity"`
	Namespace    string            `json:"namespace,omitempty"`
	Summary      string            `json:"summary,omitempty"`
	StartsAt     *time.Time        `json:"starts_at,omitempty"`
	GeneratorURL string            `json:"generator_url,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// BlockingAlert is an active alert that blocks one or more maintenance gates.
type BlockingAlert struct {
	Name         string     `json:"name"`
	Severity     string     `json:"severity"`
	Namespace    string     `json:"namespace,omitempty"`
	Summary      string     `json:"summary,omitempty"`
	Gate         string     `json:"gate"`
	StartsAt     *time.Time `json:"starts_at,omitempty"`
	GeneratorURL string     `json:"generator_url,omitempty"`
}

// SafetyGateStatus describes the evaluated state of one configured safety gate.
type SafetyGateStatus struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Enabled bool   `json:"enabled"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
}

// ReadinessSummary summarizes whether scheduled maintenance can safely proceed.
type ReadinessSummary struct {
	Status              string   `json:"status"`
	ReadyForMaintenance bool     `json:"ready_for_maintenance"`
	Summary             string   `json:"summary"`
	BlockingReasons     []string `json:"blocking_reasons"`
}

// K3sReleaseInfo holds discovered latest K3s release metadata.
type K3sReleaseInfo struct {
	LatestVersion string `json:"latest_version,omitempty"`
	ReleaseURL    string `json:"release_url,omitempty"`
	Channel       string `json:"channel,omitempty"`
}

// K3sVersionStatus compares running node versions, configured version, and latest patch/minor.
type K3sVersionStatus struct {
	ConfiguredVersion string   `json:"configured_version,omitempty"`
	CurrentVersions   []string `json:"current_versions"`
	MinVersion        string   `json:"min_version,omitempty"`
	MaxVersion        string   `json:"max_version,omitempty"`
	VersionSkew       bool     `json:"version_skew"`
	LatestVersion     string   `json:"latest_version,omitempty"`
	UpdateAvailable   bool     `json:"update_available"`
	Channel           string   `json:"channel"`
	ReleaseURL        string   `json:"release_url,omitempty"`
}

// SourceStatusMap reports the availability of each read-only status data source.
type SourceStatusMap struct {
	Kubernetes   string `json:"kubernetes"`
	Alertmanager string `json:"alertmanager"`
	K3sReleases  string `json:"k3s_releases"`
	GitOps       string `json:"gitops"`
}

// StatusSnapshot is the canonical response payload for GET /api/v1/maintenance/status.
type StatusSnapshot struct {
	CheckedAt      time.Time          `json:"checked_at"`
	Readiness      ReadinessSummary   `json:"readiness"`
	SafetyGates    []SafetyGateStatus `json:"safety_gates"`
	BlockingAlerts []BlockingAlert    `json:"blocking_alerts"`
	Kured          KuredStatus        `json:"kured"`
	Nodes          []NodeStatus       `json:"nodes"`
	K3s            K3sVersionStatus   `json:"k3s"`
	NextWindow     NextWindows        `json:"next_window"`
	Sources        SourceStatusMap    `json:"sources"`
}

// EvaluateStatus deterministically combines read-only cluster telemetry,
// active alerts, K3s release metadata, and Auto-Maintenance settings into a
// StatusSnapshot. Enabled gates fail closed when backing telemetry is absent.
func EvaluateStatus(
	now time.Time,
	settings Settings,
	configuredK3sVersion string,
	cluster *ClusterSnapshot,
	clusterSource string,
	alerts []ActiveAlert,
	alertSource string,
	release *K3sReleaseInfo,
	releaseSource string,
	gitopsSource string,
) StatusSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	checked := now.UTC()

	nodes := []NodeStatus{}
	kured := KuredStatus{}
	if cluster != nil {
		nodes = append(nodes, cluster.Nodes...)
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
		kured = cluster.Kured
		// Recompute node counters defensively from nodes slice if not already set.
		var pending, rebooting, stuck int
		for _, n := range nodes {
			if n.RebootRequired {
				pending++
			}
			if n.RebootInProgress {
				rebooting++
			}
			if n.StuckDrain {
				stuck++
			}
		}
		if kured.NodesPendingReboot == 0 && pending > 0 {
			kured.NodesPendingReboot = pending
		}
		if kured.NodesRebooting == 0 && rebooting > 0 {
			kured.NodesRebooting = rebooting
		}
		if kured.NodesStuckDraining == 0 && stuck > 0 {
			kured.NodesStuckDraining = stuck
		}
	}

	blockingAlerts := make([]BlockingAlert, 0)
	gateAlerts := map[string][]BlockingAlert{}
	for _, a := range alerts {
		gate, blocks := classifyBlockingAlert(a, settings.SafetyGates)
		if !blocks {
			continue
		}
		ba := BlockingAlert{
			Name:         a.Name,
			Severity:     strings.ToLower(strings.TrimSpace(a.Severity)),
			Namespace:    a.Namespace,
			Summary:      a.Summary,
			Gate:         gate,
			StartsAt:     a.StartsAt,
			GeneratorURL: a.GeneratorURL,
		}
		blockingAlerts = append(blockingAlerts, ba)
		gateAlerts[gate] = append(gateAlerts[gate], ba)
	}
	sort.Slice(blockingAlerts, func(i, j int) bool {
		if blockingAlerts[i].Gate != blockingAlerts[j].Gate {
			return blockingAlerts[i].Gate < blockingAlerts[j].Gate
		}
		return blockingAlerts[i].Name < blockingAlerts[j].Name
	})

	gates := []SafetyGateStatus{
		evaluateVaultGate(settings.SafetyGates.RequireVaultUnsealed, cluster, clusterSource, gateAlerts["vault_unsealed"]),
		evaluateLonghornGate(settings.SafetyGates.RequireLonghornReady, cluster, clusterSource, gateAlerts["longhorn_ready"]),
		evaluateCNPGGate(settings.SafetyGates.RequireCNPGHealthy, cluster, clusterSource, gateAlerts["cnpg_healthy"]),
		evaluateNodesGate(settings.SafetyGates.RequireNodesReady, nodes, clusterSource, gateAlerts["nodes_ready"]),
		evaluateCriticalAlertsGate(settings.SafetyGates.AbortOnCriticalAlerts, alertSource, gateAlerts["critical_alerts_clear"], blockingAlerts),
	}

	blockingReasons := make([]string, 0)
	hasFail := false
	hasUnknown := false
	for _, g := range gates {
		if !g.Enabled {
			continue
		}
		switch g.Status {
		case GateStatusFail:
			hasFail = true
			blockingReasons = append(blockingReasons, fmt.Sprintf("%s: %s", g.Label, g.Detail))
		case GateStatusUnknown:
			hasUnknown = true
			blockingReasons = append(blockingReasons, fmt.Sprintf("%s: %s", g.Label, g.Detail))
		}
	}
	if kured.NodesStuckDraining > 0 {
		hasFail = true
		blockingReasons = append(blockingReasons, fmt.Sprintf("Kured has %d node(s) stuck draining", kured.NodesStuckDraining))
	}

	readiness := ReadinessSummary{
		Status:              ReadinessReady,
		ReadyForMaintenance: true,
		Summary:             "All enabled safety gates passed; cluster is ready for scheduled maintenance.",
		BlockingReasons:     blockingReasons,
	}
	if hasFail {
		readiness.Status = ReadinessBlocked
		readiness.ReadyForMaintenance = false
		readiness.Summary = fmt.Sprintf("Maintenance blocked by %d failing safety condition(s).", len(blockingReasons))
	} else if hasUnknown {
		readiness.Status = ReadinessDegraded
		readiness.ReadyForMaintenance = false
		readiness.Summary = fmt.Sprintf("Maintenance readiness degraded; %d enabled safety gate(s) cannot be verified.", len(blockingReasons))
	}

	k3sStatus := evaluateK3sVersionStatus(configuredK3sVersion, nodes, settings.K3sUpgrade.Channel, release)

	return StatusSnapshot{
		CheckedAt:      checked,
		Readiness:      readiness,
		SafetyGates:    gates,
		BlockingAlerts: blockingAlerts,
		Kured:          kured,
		Nodes:          nodes,
		K3s:            k3sStatus,
		NextWindow:     ComputeNextWindows(settings, checked),
		Sources: SourceStatusMap{
			Kubernetes:   defaultSourceStatus(clusterSource),
			Alertmanager: defaultSourceStatus(alertSource),
			K3sReleases:  defaultSourceStatus(releaseSource),
			GitOps:       defaultSourceStatus(gitopsSource),
		},
	}
}

func defaultSourceStatus(s string) string {
	if s == "" {
		return SourceUnconfigured
	}
	return s
}

func classifyBlockingAlert(a ActiveAlert, gates SafetyGatesSettings) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(a.Name))
	ns := strings.ToLower(strings.TrimSpace(a.Namespace))
	sev := strings.ToLower(strings.TrimSpace(a.Severity))
	isMaintenanceGate := strings.EqualFold(strings.TrimSpace(a.Labels["maintenance_gate"]), "true")

	// Ignore dead-man switches and the intentional AutoRebootDisabled pause signal.
	switch name {
	case "watchdog", "infoinhibitor", "autorebootdisabled":
		return "", false
	case "automaintenancecriticalalertfiring":
		if gates.AbortOnCriticalAlerts {
			return "critical_alerts_clear", true
		}
		return "", false
	}

	isSevere := sev == "critical" || sev == "error" || sev == "page" || isMaintenanceGate

	switch {
	case name == "vaultnotready" || strings.Contains(name, "vault") || ns == "vault":
		if gates.RequireVaultUnsealed && (isSevere || strings.Contains(name, "sealed") || strings.Contains(name, "down") || strings.Contains(name, "notready")) {
			return "vault_unsealed", true
		}
	case name == "longhorninstancemanagernotready" || strings.Contains(name, "longhorn") || ns == "longhorn-system":
		if gates.RequireLonghornReady && (isSevere || strings.Contains(name, "degraded") || strings.Contains(name, "faulted") || strings.Contains(name, "down") || strings.Contains(name, "notready")) {
			return "longhorn_ready", true
		}
	case name == "cnpginstancenotready" || strings.Contains(name, "cnpg") || strings.Contains(name, "cloudnativepg") || strings.Contains(name, "postgres"):
		if gates.RequireCNPGHealthy && (isSevere || strings.Contains(name, "down") || strings.Contains(name, "unhealthy") || strings.Contains(name, "notready")) {
			return "cnpg_healthy", true
		}
	case name == "kubenodenotready" || strings.Contains(name, "nodenotready") || strings.Contains(name, "nodepressure"):
		if gates.RequireNodesReady {
			return "nodes_ready", true
		}
	}

	if gates.AbortOnCriticalAlerts && (sev == "critical" || sev == "page") {
		return "critical_alerts_clear", true
	}
	return "", false
}

func evaluateVaultGate(enabled bool, cluster *ClusterSnapshot, source string, alerts []BlockingAlert) SafetyGateStatus {
	g := SafetyGateStatus{ID: "vault_unsealed", Label: "Vault Unsealed", Enabled: enabled}
	if !enabled {
		g.Status = GateStatusDisabled
		g.Detail = "Safety gate disabled in settings"
		return g
	}
	if len(alerts) > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("%d active Vault blocking alert(s): %s", len(alerts), alerts[0].Name)
		return g
	}
	if source != SourceOK || cluster == nil || cluster.Vault == nil {
		g.Status = GateStatusUnknown
		g.Detail = "Cluster Vault health telemetry unavailable"
		return g
	}
	v := cluster.Vault
	if v.PodsTotal == 0 {
		g.Status = GateStatusFail
		g.Detail = "No Vault pods discovered in cluster"
		return g
	}
	if v.SealedCount > 0 || v.PodsReady == 0 || v.PodsReady < v.PodsTotal {
		g.Status = GateStatusFail
		if v.Detail != "" {
			g.Detail = v.Detail
		} else {
			g.Detail = fmt.Sprintf("%d/%d Vault pods ready (%d sealed)", v.PodsReady, v.PodsTotal, v.SealedCount)
		}
		return g
	}
	g.Status = GateStatusPass
	g.Detail = fmt.Sprintf("%d/%d Vault pods ready and unsealed", v.PodsReady, v.PodsTotal)
	return g
}

func evaluateLonghornGate(enabled bool, cluster *ClusterSnapshot, source string, alerts []BlockingAlert) SafetyGateStatus {
	g := SafetyGateStatus{ID: "longhorn_ready", Label: "Longhorn Storage Ready", Enabled: enabled}
	if !enabled {
		g.Status = GateStatusDisabled
		g.Detail = "Safety gate disabled in settings"
		return g
	}
	if len(alerts) > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("%d active Longhorn blocking alert(s): %s", len(alerts), alerts[0].Name)
		return g
	}
	if source != SourceOK || cluster == nil || cluster.Longhorn == nil {
		g.Status = GateStatusUnknown
		g.Detail = "Cluster Longhorn telemetry unavailable"
		return g
	}
	lh := cluster.Longhorn
	if lh.PodsTotal == 0 {
		g.Status = GateStatusFail
		g.Detail = "No Longhorn pods discovered in cluster"
		return g
	}
	if lh.PodsReady < lh.PodsTotal {
		g.Status = GateStatusFail
		if lh.Detail != "" {
			g.Detail = lh.Detail
		} else {
			g.Detail = fmt.Sprintf("%d/%d Longhorn pods ready", lh.PodsReady, lh.PodsTotal)
		}
		return g
	}
	g.Status = GateStatusPass
	g.Detail = fmt.Sprintf("%d/%d Longhorn pods ready", lh.PodsReady, lh.PodsTotal)
	return g
}

func evaluateCNPGGate(enabled bool, cluster *ClusterSnapshot, source string, alerts []BlockingAlert) SafetyGateStatus {
	g := SafetyGateStatus{ID: "cnpg_healthy", Label: "CNPG Databases Healthy", Enabled: enabled}
	if !enabled {
		g.Status = GateStatusDisabled
		g.Detail = "Safety gate disabled in settings"
		return g
	}
	if len(alerts) > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("%d active CNPG blocking alert(s): %s", len(alerts), alerts[0].Name)
		return g
	}
	if source != SourceOK || cluster == nil || cluster.CNPG == nil {
		g.Status = GateStatusUnknown
		g.Detail = "Cluster CNPG telemetry unavailable"
		return g
	}
	c := cluster.CNPG
	if c.ClustersTotal == 0 {
		g.Status = GateStatusPass
		g.Detail = "No CloudNativePG clusters deployed"
		return g
	}
	if c.ClustersHealthy < c.ClustersTotal || len(c.UnhealthyClusters) > 0 {
		g.Status = GateStatusFail
		if len(c.UnhealthyClusters) > 0 {
			g.Detail = fmt.Sprintf("Unhealthy CNPG clusters: %s", strings.Join(c.UnhealthyClusters, ", "))
		} else {
			g.Detail = fmt.Sprintf("%d/%d CNPG clusters healthy", c.ClustersHealthy, c.ClustersTotal)
		}
		return g
	}
	g.Status = GateStatusPass
	g.Detail = fmt.Sprintf("%d/%d CNPG clusters healthy (%d/%d pods ready)", c.ClustersHealthy, c.ClustersTotal, c.PodsReady, c.PodsTotal)
	return g
}

func evaluateNodesGate(enabled bool, nodes []NodeStatus, source string, alerts []BlockingAlert) SafetyGateStatus {
	g := SafetyGateStatus{ID: "nodes_ready", Label: "All Nodes Ready", Enabled: enabled}
	if !enabled {
		g.Status = GateStatusDisabled
		g.Detail = "Safety gate disabled in settings"
		return g
	}
	if len(alerts) > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("%d active node blocking alert(s): %s", len(alerts), alerts[0].Name)
		return g
	}
	if source != SourceOK {
		g.Status = GateStatusUnknown
		g.Detail = "Cluster node telemetry unavailable"
		return g
	}
	if len(nodes) == 0 {
		g.Status = GateStatusFail
		g.Detail = "No Kubernetes nodes discovered"
		return g
	}
	readyCount := 0
	var notReady []string
	var pressured []string
	for _, n := range nodes {
		if n.Ready {
			readyCount++
		} else {
			notReady = append(notReady, n.Name)
		}
		if len(n.Pressures) > 0 {
			pressured = append(pressured, fmt.Sprintf("%s (%s)", n.Name, strings.Join(n.Pressures, ",")))
		}
	}
	if len(notReady) > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("%d/%d nodes Ready; not ready: %s", readyCount, len(nodes), strings.Join(notReady, ", "))
		return g
	}
	if len(pressured) > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("Node pressure detected on %s", strings.Join(pressured, "; "))
		return g
	}
	g.Status = GateStatusPass
	g.Detail = fmt.Sprintf("%d/%d nodes Ready with no pressure conditions", readyCount, len(nodes))
	return g
}

func evaluateCriticalAlertsGate(enabled bool, alertSource string, criticalGateAlerts []BlockingAlert, allBlocking []BlockingAlert) SafetyGateStatus {
	g := SafetyGateStatus{ID: "critical_alerts_clear", Label: "No Critical Alerts", Enabled: enabled}
	if !enabled {
		g.Status = GateStatusDisabled
		g.Detail = "Safety gate disabled in settings"
		return g
	}
	if alertSource != SourceOK {
		g.Status = GateStatusUnknown
		g.Detail = "Alertmanager feed unavailable"
		return g
	}
	criticalCount := len(criticalGateAlerts)
	for _, a := range allBlocking {
		if a.Gate != "critical_alerts_clear" && (a.Severity == "critical" || a.Severity == "page") {
			criticalCount++
		}
	}
	if criticalCount > 0 {
		g.Status = GateStatusFail
		g.Detail = fmt.Sprintf("%d active critical alert(s) firing", criticalCount)
		return g
	}
	g.Status = GateStatusPass
	g.Detail = "0 active critical alerts"
	return g
}

func evaluateK3sVersionStatus(configured string, nodes []NodeStatus, channel string, release *K3sReleaseInfo) K3sVersionStatus {
	if channel == "" {
		channel = ChannelPatch
	}
	versionSet := make(map[string]bool)
	versions := make([]string, 0)
	for _, n := range nodes {
		v := strings.TrimSpace(n.K3sVersion)
		if v != "" && !versionSet[v] {
			versionSet[v] = true
			versions = append(versions, v)
		}
	}
	sort.Slice(versions, func(i, j int) bool {
		return CompareK3sVersions(versions[i], versions[j]) < 0
	})

	status := K3sVersionStatus{
		ConfiguredVersion: strings.TrimSpace(configured),
		CurrentVersions:   versions,
		Channel:           channel,
	}
	if len(versions) > 0 {
		status.MinVersion = versions[0]
		status.MaxVersion = versions[len(versions)-1]
		status.VersionSkew = len(versions) > 1
	}
	if release != nil {
		status.LatestVersion = strings.TrimSpace(release.LatestVersion)
		status.ReleaseURL = strings.TrimSpace(release.ReleaseURL)
	}

	baseline := status.MinVersion
	if baseline == "" {
		baseline = status.ConfiguredVersion
	}
	if baseline != "" && status.LatestVersion != "" && CompareK3sVersions(status.LatestVersion, baseline) > 0 {
		status.UpdateAvailable = true
	} else if status.ConfiguredVersion != "" && status.MinVersion != "" && CompareK3sVersions(status.ConfiguredVersion, status.MinVersion) > 0 {
		status.UpdateAvailable = true
	}
	return status
}

type parsedK3sVersion struct {
	major int
	minor int
	patch int
	k3s   int
	valid bool
}

var k3sVersionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:\+k3s(\d+))?`)

func parseK3sVersion(raw string) parsedK3sVersion {
	m := k3sVersionRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) < 4 {
		return parsedK3sVersion{}
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	pat, _ := strconv.Atoi(m[3])
	k3sNum := 0
	if len(m) >= 5 && m[4] != "" {
		k3sNum, _ = strconv.Atoi(m[4])
	}
	return parsedK3sVersion{major: maj, minor: min, patch: pat, k3s: k3sNum, valid: true}
}

// CompareK3sVersions compares two K3s version strings (e.g. v1.35.6+k3s1 vs v1.35.10+k3s1).
// Returns -1 if a < b, 0 if equal, +1 if a > b.
func CompareK3sVersions(a, b string) int {
	pa, pb := parseK3sVersion(a), parseK3sVersion(b)
	if !pa.valid || !pb.valid {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	for _, pair := range [][2]int{{pa.major, pb.major}, {pa.minor, pb.minor}, {pa.patch, pb.patch}, {pa.k3s, pb.k3s}} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	return 0
}
