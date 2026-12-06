package legacyserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

func TestAlertmanagerWebhookIngestionLoopGuardAndResolution(t *testing.T) {
	eng := remediation.NewEngine(nil)
	defer eng.Close()

	var cbFiring []*scanner.Issue
	var cbResolved []string
	srv := NewServer(0, nil, triage.NewRuleBasedProvider(), eng, nil, ServerOptions{
		APIToken:                  "api-token-for-ui",
		AlertmanagerWebhookSecret: "am-webhook-secret",
		OnAlertmanagerIssues: func(firing []*scanner.Issue, resolvedIDs []string) {
			cbFiring = append(cbFiring, firing...)
			cbResolved = append(cbResolved, resolvedIDs...)
		},
	})
	h, err := srv.newHandler()
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}

	firingPayload := `{
		"status": "firing",
		"alerts": [
			{
				"status": "firing",
				"labels": {
					"alertname": "MalwareScanFailed",
					"severity": "critical",
					"namespace": "security",
					"job_name": "clamav-scan-1"
				},
				"annotations": {"summary": "ClamAV failed"}
			},
			{
				"status": "firing",
				"labels": {
					"alertname": "KubebeeSREHighIssue",
					"component": "kubebee-sre",
					"severity": "high"
				}
			}
		]
	}`

	// 1. Missing webhook secret -> 401 (even without API token, webhook validates its own secret)
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", strings.NewReader(firingPayload))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing secret status = %d, want 401", rr.Code)
	}

	// 2. Valid secret -> 200, ingests MalwareScanFailed and ignores KubebeeSRE loop alert
	req = httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", strings.NewReader(firingPayload))
	req.Header.Set("X-Alertmanager-Secret", "am-webhook-secret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid webhook status = %d, want 200, body=%s", rr.Code, rr.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp["firing_accepted"] != float64(1) || resp["ignored_count"] != float64(1) {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(cbFiring) != 1 || cbFiring[0].Category != scanner.CategoryPrometheusAlert {
		t.Fatalf("expected 1 callback firing issue, got %+v", cbFiring)
	}
	if len(srv.ActiveWebhookIssues()) != 1 {
		t.Fatalf("expected 1 active webhook issue, got %d", len(srv.ActiveWebhookIssues()))
	}

	// 3. Resolved webhook clears the active issue and fires resolved callback
	resolvedPayload := `{
		"status": "resolved",
		"alerts": [
			{
				"status": "resolved",
				"labels": {
					"alertname": "MalwareScanFailed",
					"severity": "critical",
					"namespace": "security",
					"job_name": "clamav-scan-1"
				}
			}
		]
	}`
	req = httptest.NewRequest(http.MethodPost, "/api/webhooks/alertmanager", strings.NewReader(resolvedPayload))
	req.Header.Set("X-Alertmanager-Secret", "am-webhook-secret")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("resolved webhook status = %d, want 200", rr.Code)
	}
	if len(srv.ActiveWebhookIssues()) != 0 {
		t.Fatalf("expected 0 active webhook issues after resolved, got %d", len(srv.ActiveWebhookIssues()))
	}
	if len(cbResolved) != 1 || cbResolved[0] != cbFiring[0].ID {
		t.Fatalf("expected resolved ID %q, got %+v", cbFiring[0].ID, cbResolved)
	}
}
