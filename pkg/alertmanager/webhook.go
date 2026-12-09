package alertmanager

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
)

// MaxWebhookPayloadBytes bounds incoming Alertmanager webhook payloads.
const MaxWebhookPayloadBytes = 1024 * 1024 // 1 MiB

var (
	ErrUnauthorized    = errors.New("invalid or missing alertmanager webhook authentication token")
	ErrPayloadTooLarge = errors.New("alertmanager webhook payload exceeds maximum permitted size")
	ErrInvalidJSON     = errors.New("invalid alertmanager webhook JSON payload")
)

// WebhookPayload models the standard Alertmanager v4 webhook JSON schema.
type WebhookPayload struct {
	Version           string            `json:"version,omitempty"`
	GroupKey          string            `json:"groupKey,omitempty"`
	Status            string            `json:"status,omitempty"`
	Receiver          string            `json:"receiver,omitempty"`
	GroupLabels       map[string]string `json:"groupLabels,omitempty"`
	CommonLabels      map[string]string `json:"commonLabels,omitempty"`
	CommonAnnotations map[string]string `json:"commonAnnotations,omitempty"`
	ExternalURL       string            `json:"externalURL,omitempty"`
	Alerts            []WebhookAlert    `json:"alerts"`
}

// WebhookAlert models a single alert item inside an Alertmanager webhook payload.
type WebhookAlert struct {
	Status       string            `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt"`
	GeneratorURL string            `json:"generatorURL,omitempty"`
	Fingerprint  string            `json:"fingerprint,omitempty"`
}

// ParsedWebhook carries firing issues to ingest and resolved issue IDs to clear.
type ParsedWebhook struct {
	FiringIssues     []*scanner.Issue
	ResolvedIssueIDs []string
	IgnoredCount     int
}

// AuthenticateRequest checks X-Alertmanager-Secret or Authorization: Bearer when
// expectedToken is non-empty. Query-string tokens (?token=) are always rejected.
func AuthenticateRequest(r *http.Request, expectedToken string) bool {
	if r == nil {
		return false
	}
	if r.URL != nil && r.URL.Query().Has("token") {
		return false
	}
	expectedToken = strings.TrimSpace(expectedToken)
	if expectedToken == "" {
		return true
	}

	token := strings.TrimSpace(r.Header.Get("X-Alertmanager-Secret"))
	if token == "" {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			token = strings.TrimSpace(auth[7:])
		}
	}
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) == 1
}

// ParseWebhookPayload validates, parses, deduplicates, sanitizes, and converts
// an Alertmanager v4 webhook payload into Kubebee SRE issues and resolved IDs.
//
// Loop prevention: any alert originating from kubebee-sre (component="kubebee-sre"
// or alertname prefixed with "KubebeeSRE") or noise heartbeats (Watchdog,
// InfoInhibitor) is unconditionally ignored.
func ParseWebhookPayload(w http.ResponseWriter, r *http.Request, expectedToken string) (*ParsedWebhook, error) {
	if !AuthenticateRequest(r, expectedToken) {
		return nil, ErrUnauthorized
	}

	limited := http.MaxBytesReader(w, r.Body, MaxWebhookPayloadBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return nil, ErrPayloadTooLarge
		}
		return nil, err
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, ErrInvalidJSON
	}

	var payload WebhookPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return nil, ErrInvalidJSON
	}
	return ConvertPayload(&payload, time.Now().UTC()), nil
}

// ConvertPayload converts a decoded Alertmanager webhook payload into sanitized
// Kubebee SRE issues and resolved issue IDs.
func ConvertPayload(payload *WebhookPayload, now time.Time) *ParsedWebhook {
	out := &ParsedWebhook{}
	if payload == nil {
		return out
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	seenFiring := make(map[string]bool)
	seenResolved := make(map[string]bool)

	for _, alert := range payload.Alerts {
		if shouldIgnoreAlert(alert, payload) {
			out.IgnoredCount++
			continue
		}
		status := strings.ToLower(strings.TrimSpace(alert.Status))
		if status == "" {
			status = strings.ToLower(strings.TrimSpace(payload.Status))
		}
		issue := alertToIssue(alert, payload, now)
		if issue == nil {
			out.IgnoredCount++
			continue
		}
		if status == "resolved" {
			if !seenResolved[issue.ID] {
				seenResolved[issue.ID] = true
				out.ResolvedIssueIDs = append(out.ResolvedIssueIDs, issue.ID)
			}
			continue
		}
		if !seenFiring[issue.ID] {
			seenFiring[issue.ID] = true
			out.FiringIssues = append(out.FiringIssues, issue)
		}
	}
	return out
}

func shouldIgnoreAlert(alert WebhookAlert, payload *WebhookPayload) bool {
	alertname := firstLabel(alert.Labels, payload.CommonLabels, "alertname")
	if alertname == "" {
		return true
	}
	lowerName := strings.ToLower(alertname)
	if lowerName == "watchdog" || lowerName == "infoinhibitor" || strings.HasPrefix(lowerName, "kubebeesre") {
		return true
	}
	comp := strings.ToLower(firstLabel(alert.Labels, payload.CommonLabels, "component"))
	src := strings.ToLower(firstLabel(alert.Labels, payload.CommonLabels, "source"))
	if comp == "kubebee-sre" || src == "kubebee-sre" {
		return true
	}
	return false
}

func alertToIssue(alert WebhookAlert, payload *WebhookPayload, now time.Time) *scanner.Issue {
	alertname := firstLabel(alert.Labels, payload.CommonLabels, "alertname")
	if alertname == "" {
		return nil
	}
	ns := firstLabel(alert.Labels, payload.CommonLabels, "namespace", "exported_namespace")
	kind, name := resolveAlertTarget(alert.Labels, payload.CommonLabels, alertname)

	idKey := string(scanner.CategoryPrometheusAlert) + "-" + alertname
	if container := firstLabel(alert.Labels, payload.CommonLabels, "container"); container != "" {
		idKey += "-" + container
	}
	id := scanner.GenerateIssueID(ns, kind, name, idKey)

	sev := mapAlertSeverity(firstLabel(alert.Labels, payload.CommonLabels, "severity"))
	summaryText := firstLabel(alert.Annotations, payload.CommonAnnotations, "summary", "message")
	descText := firstLabel(alert.Annotations, payload.CommonAnnotations, "description")
	runbookURL := firstLabel(alert.Annotations, payload.CommonAnnotations, "runbook_url")

	summary := fmt.Sprintf("Prometheus alert [%s]: %s", alertname, name)
	if summaryText != "" {
		summary = fmt.Sprintf("Prometheus alert [%s]: %s", alertname, sanitizer.SanitizeText(summaryText))
	}

	var detailLines []string
	detailLines = append(detailLines, fmt.Sprintf("Alertmanager alert %q is firing (severity=%s).", alertname, sev))
	if descText != "" {
		detailLines = append(detailLines, "Description: "+sanitizer.SanitizeText(descText))
	}
	mergedLabels := mergeMaps(payload.CommonLabels, alert.Labels)
	if len(mergedLabels) > 0 {
		keys := make([]string, 0, len(mergedLabels))
		for k := range mergedLabels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var labelPairs []string
		for _, k := range keys {
			v := strings.TrimSpace(mergedLabels[k])
			if v != "" {
				labelPairs = append(labelPairs, fmt.Sprintf("%s=%s", k, sanitizer.SanitizeText(v)))
			}
		}
		if len(labelPairs) > 0 {
			detailLines = append(detailLines, "Labels: "+strings.Join(labelPairs, ", "))
		}
	}
	if alert.Fingerprint != "" {
		detailLines = append(detailLines, "Fingerprint: "+sanitizer.SanitizeText(alert.Fingerprint))
	}

	firstObs := alert.StartsAt
	if firstObs.IsZero() {
		firstObs = now
	}
	var parent *scanner.ResourceRef
	if dep := firstLabel(alert.Labels, payload.CommonLabels, "deployment"); dep != "" {
		parent = &scanner.ResourceRef{Namespace: ns, Kind: "Deployment", Name: dep}
	} else if sts := firstLabel(alert.Labels, payload.CommonLabels, "statefulset"); sts != "" {
		parent = &scanner.ResourceRef{Namespace: ns, Kind: "StatefulSet", Name: sts}
	} else if ds := firstLabel(alert.Labels, payload.CommonLabels, "daemonset"); ds != "" {
		parent = &scanner.ResourceRef{Namespace: ns, Kind: "DaemonSet", Name: ds}
	}

	details := strings.Join(detailLines, "\n")
	return &scanner.Issue{
		AnalyzerNames: []string{"AlertmanagerWebhook"},
		ID:            id,
		Namespace:     ns,
		Kind:          kind,
		Name:          name,
		Severity:      sev,
		Category:      scanner.CategoryPrometheusAlert,
		Group:         scanner.ResolveFindingGroup(scanner.CategoryPrometheusAlert),
		Summary:       summary,
		Details:       details,
		Events:        []string{summary},
		Parent:        parent,
		DocsURL:       sanitizer.SanitizeURL(runbookURL),
		FirstObserved: firstObs,
		LastObserved:  now,
	}
}

func resolveAlertTarget(labels, common map[string]string, alertname string) (string, string) {
	if pod := firstLabel(labels, common, "exported_pod"); pod != "" {
		return "Pod", pod
	}
	pod := firstLabel(labels, common, "pod")
	if pod != "" && !isMetricsExporterScrapePod(labels, common, pod) {
		return "Pod", pod
	}
	if dep := firstLabel(labels, common, "deployment"); dep != "" {
		return "Deployment", dep
	}
	if sts := firstLabel(labels, common, "statefulset"); sts != "" {
		return "StatefulSet", sts
	}
	if ds := firstLabel(labels, common, "daemonset"); ds != "" {
		return "DaemonSet", ds
	}
	if job := firstLabel(labels, common, "job_name"); job != "" {
		return "Job", job
	}
	if cj := firstLabel(labels, common, "cronjob"); cj != "" {
		return "CronJob", cj
	}
	if pvc := firstLabel(labels, common, "persistentvolumeclaim"); pvc != "" {
		return "PersistentVolumeClaim", pvc
	}
	if pod != "" {
		return "Pod", pod
	}
	if svc := firstLabel(labels, common, "service"); svc != "" {
		return "Service", svc
	}
	if node := firstLabel(labels, common, "node", "host", "hostname"); node != "" {
		return "Node", node
	}
	if inst := firstLabel(labels, common, "instance"); inst != "" {
		return "Node", inst
	}
	return "PrometheusRule", alertname
}

func isMetricsExporterScrapePod(labels, common map[string]string, pod string) bool {
	if strings.Contains(strings.ToLower(pod), "kube-state-metrics") {
		return true
	}
	for _, key := range []string{"container", "job", "service"} {
		if strings.Contains(strings.ToLower(firstLabel(labels, common, key)), "kube-state-metrics") {
			return true
		}
	}
	return false
}

func mapAlertSeverity(raw string) scanner.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "page", "emergency":
		return scanner.SeverityCritical
	case "high", "warning", "error":
		return scanner.SeverityHigh
	case "info", "medium":
		return scanner.SeverityMedium
	case "low", "none":
		return scanner.SeverityLow
	default:
		return scanner.SeverityHigh
	}
}

func firstLabel(primary, fallback map[string]string, keys ...string) string {
	for _, k := range keys {
		if primary != nil {
			if v := strings.TrimSpace(primary[k]); v != "" {
				return v
			}
		}
		if fallback != nil {
			if v := strings.TrimSpace(fallback[k]); v != "" {
				return v
			}
		}
	}
	return ""
}

func mergeMaps(base, overlay map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(overlay))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}
