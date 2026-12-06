package legacyserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubebee-com/sre/pkg/notifier"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/triage"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestConfigAPIDoesNotExposeWebhookURLSecrets(t *testing.T) {
	const canary = "config-url-query-canary-1234567890"
	n := notifier.NewWebhookNotifier("https://hooks.example.invalid/services/team/opaque-path-token-1234567890?token="+canary, "https://sre.example.invalid")
	s := NewServer(0, nil, triage.NewRuleBasedProvider(), remediation.NewEngine(k8sfake.NewSimpleClientset()), n)
	rr := serveTestRequest(testHandler(t, s), http.MethodGet, "/api/config", "", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), canary) || strings.Contains(rr.Body.String(), "opaque-path-token-1234567890") {
		t.Fatalf("GET /api/config exposed webhook URL secret: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "webhook_configured") {
		t.Fatalf("GET /api/config omitted configuration state: %s", rr.Body.String())
	}
}

func TestNotifyTestScrubsAdHocWebhookURLAndConfigUpdatesRedactor(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	const (
		adhocSecret   = "adhoc-notify-secret-1234"
		querySecret   = "adhoc-query-secret-5678"
		updatedSecret = "updated-config-secret-9012"
	)

	n := notifier.NewWebhookNotifier("", "https://sre.example.invalid")
	s := NewServer(0, nil, triage.NewRuleBasedProvider(), remediation.NewEngine(k8sfake.NewSimpleClientset()), n, ServerOptions{
		APIToken: "admin-token",
	})
	h := testHandler(t, s)

	adhocTarget := deadURL + "/services/T1/B2/" + adhocSecret + "?token=" + querySecret
	body, _ := json.Marshal(map[string]string{"webhook_url": adhocTarget})
	rr := serveJSONAuthRequest(h, http.MethodPost, "/api/notify/test", string(body), "admin-token")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/notify/test status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	for _, secret := range []string{adhocSecret, querySecret} {
		if strings.Contains(rr.Body.String(), secret) {
			t.Fatalf("POST /api/notify/test leaked %q: %s", secret, rr.Body.String())
		}
	}

	cfgPayload, _ := json.Marshal(map[string]string{"webhook_url": deadURL + "/custom/" + updatedSecret})
	cfgRR := serveJSONAuthRequest(h, http.MethodPost, "/api/config", string(cfgPayload), "admin-token")
	if cfgRR.Code != http.StatusOK {
		t.Fatalf("POST /api/config status = %d: %s", cfgRR.Code, cfgRR.Body.String())
	}
	if scrubbed := s.currentRedactor().SanitizeText("leaked " + updatedSecret); strings.Contains(scrubbed, updatedSecret) {
		t.Fatalf("Server redactor was not refreshed after POST /api/config: %q", scrubbed)
	}

	testRR := serveJSONAuthRequest(h, http.MethodPost, "/api/notify/test", `{}`, "admin-token")
	if testRR.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/notify/test configured status = %d, want 400", testRR.Code)
	}
	if strings.Contains(testRR.Body.String(), updatedSecret) {
		t.Fatalf("POST /api/notify/test leaked updated webhook secret: %s", testRR.Body.String())
	}
}

func TestLegacyFalcoWebhookInternalFallbackAndQueryRejection(t *testing.T) {
	s := NewServer(0, nil, triage.NewRuleBasedProvider(), remediation.NewEngine(k8sfake.NewSimpleClientset()), nil)
	h := testHandler(t, s)

	t.Setenv("SRE_FALCO_WEBHOOK_SECRET", "")
	rr := serveTestRequest(h, http.MethodPost, "/api/webhooks/falco", `{"rule":"test"}`, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("empty Falco secret cluster-internal status = %d, want 200: %s", rr.Code, rr.Body.String())
	}

	emptyQRR := serveTestRequest(h, http.MethodPost, "/api/webhooks/falco?token=anything", `{"rule":"test"}`, "")
	if emptyQRR.Code != http.StatusUnauthorized {
		t.Fatalf("query token Falco auth with empty secret status = %d, want 401", emptyQRR.Code)
	}

	const falcoSecret = "falco-legacy-secret-1234"
	t.Setenv("SRE_FALCO_WEBHOOK_SECRET", falcoSecret)
	missingRR := serveTestRequest(h, http.MethodPost, "/api/webhooks/falco", `{"rule":"test"}`, "")
	if missingRR.Code != http.StatusUnauthorized {
		t.Fatalf("missing header token when secret configured status = %d, want 401", missingRR.Code)
	}
	qRR := serveTestRequest(h, http.MethodPost, "/api/webhooks/falco?token="+falcoSecret, `{"rule":"test"}`, "")
	if qRR.Code != http.StatusUnauthorized {
		t.Fatalf("query token Falco auth status = %d, want 401", qRR.Code)
	}
}
