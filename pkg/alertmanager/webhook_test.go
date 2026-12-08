package alertmanager

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
)

func TestAuthenticateRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", nil)
	if !AuthenticateRequest(req, "") {
		t.Fatal("expected empty configured secret to allow request")
	}

	if AuthenticateRequest(req, "top-secret") {
		t.Fatal("expected missing secret header to fail")
	}

	reqWithHeader := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", nil)
	reqWithHeader.Header.Set("X-Alertmanager-Secret", "top-secret")
	if !AuthenticateRequest(reqWithHeader, "top-secret") {
		t.Fatal("expected matching X-Alertmanager-Secret to pass")
	}

	reqWithBearer := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", nil)
	reqWithBearer.Header.Set("Authorization", "Bearer top-secret")
	if !AuthenticateRequest(reqWithBearer, "top-secret") {
		t.Fatal("expected matching Bearer token to pass")
	}

	reqWithQuery := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager?token=top-secret", nil)
	if AuthenticateRequest(reqWithQuery, "top-secret") {
		t.Fatal("expected query parameter secret to be rejected")
	}

	reqWrong := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", nil)
	reqWrong.Header.Set("X-Alertmanager-Secret", "wrong-secret")
	if AuthenticateRequest(reqWrong, "top-secret") {
		t.Fatal("expected mismatched secret to fail")
	}
}

func TestParseAndConvertWebhookPayload(t *testing.T) {
	body := `{
		"version": "4",
		"groupKey": "{}:{alertname=\"MalwareScanFailed\"}",
		"status": "firing",
		"receiver": "kubebee-sre-webhook",
		"commonLabels": {"cluster": "myk3s"},
		"alerts": [
			{
				"status": "firing",
				"labels": {
					"alertname": "MalwareScanFailed",
					"severity": "critical",
					"namespace": "security",
					"job_name": "clamav-scan-29999",
					"service": "clamav"
				},
				"annotations": {
					"summary": "ClamAV malware scan failed",
					"description": "Exit code 2 on node-a"
				},
				"fingerprint": "abc1234567890",
				"startsAt": "2026-12-06T12:00:00Z"
			},
			{
				"status": "firing",
				"labels": {
					"alertname": "CPUThrottlingHigh",
					"severity": "warning",
					"namespace": "quantvibe",
					"pod": "trader-0",
					"container": "engine"
				},
				"annotations": {
					"summary": "Container CPU throttling > 25%"
				},
				"fingerprint": "def9876543210"
			},
			{
				"status": "resolved",
				"labels": {
					"alertname": "KubePodCrashLooping",
					"severity": "warning",
					"namespace": "apps",
					"pod": "api-123"
				},
				"fingerprint": "res0000111122"
			},
			{
				"status": "firing",
				"labels": {
					"alertname": "KubebeeSREHighIssue",
					"component": "kubebee-sre",
					"severity": "high"
				},
				"fingerprint": "loop0001"
			},
			{
				"status": "firing",
				"labels": {
					"alertname": "Watchdog",
					"severity": "none"
				},
				"fingerprint": "watchdog1"
			},
			{
				"status": "firing",
				"labels": {
					"alertname": "InfoInhibitor",
					"severity": "info"
				},
				"fingerprint": "info1"
			}
		]
	}`

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", strings.NewReader(body))
	req.Header.Set("X-Alertmanager-Secret", "s3cr3t")
	res, err := ParseWebhookPayload(rec, req, "s3cr3t")
	if err != nil {
		t.Fatalf("ParseWebhookPayload() error = %v", err)
	}

	if len(res.FiringIssues) != 2 {
		t.Fatalf("expected 2 firing issues, got %d", len(res.FiringIssues))
	}
	if len(res.ResolvedIssueIDs) != 1 {
		t.Fatalf("expected 1 resolved issue ID, got %d", len(res.ResolvedIssueIDs))
	}
	if res.IgnoredCount != 3 {
		t.Fatalf("expected 3 loop/meta ignored alerts, got %d", res.IgnoredCount)
	}

	first := res.FiringIssues[0]
	if first.Category != scanner.CategoryPrometheusAlert {
		t.Fatalf("category = %s, want %s", first.Category, scanner.CategoryPrometheusAlert)
	}
	if first.Severity != scanner.SeverityCritical {
		t.Fatalf("severity = %s, want CRITICAL", first.Severity)
	}
	if first.Namespace != "security" || first.Kind != "Job" || first.Name != "clamav-scan-29999" {
		t.Fatalf("unexpected target: %s/%s/%s", first.Namespace, first.Kind, first.Name)
	}

	second := res.FiringIssues[1]
	if second.Severity != scanner.SeverityHigh {
		t.Fatalf("warning severity should map to HIGH, got %s", second.Severity)
	}
	if second.Namespace != "quantvibe" || second.Kind != "Pod" || second.Name != "trader-0" {
		t.Fatalf("unexpected second target: %s/%s/%s", second.Namespace, second.Kind, second.Name)
	}
	if res.ResolvedIssueIDs[0] == "" {
		t.Fatal("expected non-empty resolved issue ID")
	}
}

func TestLoopPreventionBySourceAndPrefix(t *testing.T) {
	payload := &WebhookPayload{
		Alerts: []WebhookAlert{
			{
				Status: "firing",
				Labels: map[string]string{
					"alertname": "KubebeeSRECriticalFinding",
					"severity":  "critical",
				},
			},
			{
				Status: "firing",
				Labels: map[string]string{
					"alertname": "CustomAlert",
					"source":    "kubebee-sre",
					"severity":  "warning",
				},
			},
		},
	}
	res := ConvertPayload(payload, time.Now().UTC())
	if len(res.FiringIssues) != 0 {
		t.Fatalf("expected 0 firing issues, got %d", len(res.FiringIssues))
	}
	if res.IgnoredCount != 2 {
		t.Fatalf("expected 2 ignored alerts, got %d", res.IgnoredCount)
	}
}

func TestResolveKubeStateMetricsAlertPrefersWorkloadOverScrapePod(t *testing.T) {
	payload := &WebhookPayload{
		Alerts: []WebhookAlert{
			{
				Status: "firing",
				Labels: map[string]string{
					"alertname": "KubeJobFailed",
					"container": "kube-state-metrics",
					"job":       "kube-state-metrics",
					"job_name":  "quantvibe-discovery-refresh-29946150",
					"namespace": "quantvibe",
					"pod":       "monitoring-monitoring-kube-state-metrics-74dcf8956d-w8v9t",
					"service":   "monitoring-monitoring-kube-state-metrics",
					"severity":  "warning",
				},
			},
			{
				Status: "firing",
				Labels: map[string]string{
					"alertname": "KubePodCrashLooping",
					"job":       "kube-state-metrics",
					"namespace": "apps",
					"pod":       "api-0",
					"severity":  "warning",
				},
			},
		},
	}

	res := ConvertPayload(payload, time.Now().UTC())
	if len(res.FiringIssues) != 2 {
		t.Fatalf("expected 2 firing issues, got %d", len(res.FiringIssues))
	}
	jobIssue := res.FiringIssues[0]
	if jobIssue.Namespace != "quantvibe" || jobIssue.Kind != "Job" || jobIssue.Name != "quantvibe-discovery-refresh-29946150" {
		t.Fatalf("KubeJobFailed target = %s/%s/%s, want quantvibe/Job/quantvibe-discovery-refresh-29946150", jobIssue.Namespace, jobIssue.Kind, jobIssue.Name)
	}
	podIssue := res.FiringIssues[1]
	if podIssue.Namespace != "apps" || podIssue.Kind != "Pod" || podIssue.Name != "api-0" {
		t.Fatalf("KubePodCrashLooping target = %s/%s/%s, want apps/Pod/api-0", podIssue.Namespace, podIssue.Kind, podIssue.Name)
	}
}
