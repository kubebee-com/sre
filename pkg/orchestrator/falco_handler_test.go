package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubebee-com/sre/pkg/authorization"
	"github.com/kubebee-com/sre/pkg/identity"
	"github.com/kubebee-com/sre/pkg/storage/postgres"
)

type failingBodyReader struct {
	err error
}

func (r failingBodyReader) Read([]byte) (int, error) { return 0, r.err }
func (r failingBodyReader) Close() error             { return nil }

func TestFalcoWebhookHandler(t *testing.T) {
	srv := &Server{
		config: Config{
			FalcoSecret: "secret-falco-12345",
		},
	}

	// 1. Missing auth token
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/falco", bytes.NewReader([]byte(`{"rule":"test"}`)))
	w := httptest.NewRecorder()
	srv.falcoWebhook(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", w.Code)
	}

	// 2. Invalid auth token
	req = httptest.NewRequest(http.MethodPost, "/api/webhooks/falco", bytes.NewReader([]byte(`{"rule":"test"}`)))
	req.Header.Set("X-Falco-Token", "wrong-token")
	w = httptest.NewRecorder()
	srv.falcoWebhook(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", w.Code)
	}

	// 3. Valid auth token with single event
	eventJSON := `{
		"output": "10:00:00.000: Warning Shell spawned in container (k8s.ns=default k8s.pod=nginx-xyz)",
		"priority": "Warning",
		"rule": "Terminal shell in container",
		"output_fields": {
			"k8s.ns.name": "default",
			"k8s.pod.name": "nginx-xyz"
		}
	}`
	req = httptest.NewRequest(http.MethodPost, "/api/webhooks/falco?organization_id=myorg&cluster_id=prod&application_id=payments", bytes.NewReader([]byte(eventJSON)))
	req.Header.Set("X-Falco-Token", "secret-falco-12345")
	w = httptest.NewRecorder()
	srv.falcoWebhook(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "accepted" {
		t.Errorf("expected status accepted, got %v", resp["status"])
	}
	if resp["events_processed"].(float64) != 1 {
		t.Errorf("expected 1 processed event, got %v", resp["events_processed"])
	}

	// 4. Valid auth token with array of events via Bearer token
	batchJSON := `[
		{"output": "Alert 1", "priority": "Error", "rule": "Rule 1"},
		{"output": "Alert 2", "priority": "Critical", "rule": "Rule 2"}
	]`
	req = httptest.NewRequest(http.MethodPost, "/api/webhooks/falco?organization_id=myorg&cluster_id=prod&application_id=payments", bytes.NewReader([]byte(batchJSON)))
	req.Header.Set("Authorization", "Bearer secret-falco-12345")
	w = httptest.NewRecorder()
	srv.falcoWebhook(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for batch, got %d: %s", w.Code, w.Body.String())
	}

	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["events_processed"].(float64) != 2 {
		t.Errorf("expected 2 processed events, got %v", resp["events_processed"])
	}
}

func TestFalcoWebhookServeHTTPRoutingFailClosedAndGenericErrors(t *testing.T) {
	scope := identity.Scope{OrganizationID: "org1", ClusterID: "cluster1", ApplicationID: "app1"}
	policy, err := authorization.NewPolicy([]authorization.Binding{{Scope: scope, Group: "team", Role: authorization.Owner}})
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}

	const falcoSecret = "secret-falco-servehttp-1234"
	srv, err := New(Config{
		DB:     &postgres.Store{},
		Policy: policy,
		Verifier: verifierFunc(func(_ context.Context, _ string) (identity.Principal, error) {
			return identity.Principal{}, identity.ErrUnauthenticated
		}),
		PublicURL:   "https://sre.example",
		FalcoSecret: falcoSecret,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// 1. POST /api/webhooks/falco succeeds with X-Falco-Token without OIDC JWT
	srv.config.DB = nil // avoid nil-DB dereference inside falcoWebhook after New() validation
	req := httptest.NewRequest(http.MethodPost, "/api/webhooks/falco", bytes.NewReader([]byte(`{"rule":"Shell","priority":"Warning","output":"alert"}`)))
	req.Header.Set("X-Falco-Token", falcoSecret)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/webhooks/falco with X-Falco-Token status = %d, want 200: %s", w.Code, w.Body.String())
	}

	// 2. Query ?token= rejected via ServeHTTP
	qReq := httptest.NewRequest(http.MethodPost, "/api/webhooks/falco?token="+falcoSecret, bytes.NewReader([]byte(`{"rule":"Shell"}`)))
	qW := httptest.NewRecorder()
	srv.ServeHTTP(qW, qReq)
	if qW.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/webhooks/falco?token= status = %d, want 401", qW.Code)
	}

	// 3. Empty FalcoSecret falls back to cluster-internal mode (still rejects ?token=)
	t.Setenv("SRE_FALCO_WEBHOOK_SECRET", "")
	srv.config.FalcoSecret = ""
	emptyReq := httptest.NewRequest(http.MethodPost, "/api/webhooks/falco", bytes.NewReader([]byte(`{"rule":"Shell"}`)))
	emptyW := httptest.NewRecorder()
	srv.ServeHTTP(emptyW, emptyReq)
	if emptyW.Code != http.StatusOK {
		t.Fatalf("POST /api/webhooks/falco with empty secret status = %d, want 200: %s", emptyW.Code, emptyW.Body.String())
	}
	emptyQueryReq := httptest.NewRequest(http.MethodPost, "/api/webhooks/falco?token=abc", bytes.NewReader([]byte(`{"rule":"Shell"}`)))
	emptyQueryW := httptest.NewRecorder()
	srv.ServeHTTP(emptyQueryW, emptyQueryReq)
	if emptyQueryW.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/webhooks/falco?token= with empty secret status = %d, want 401", emptyQueryW.Code)
	}

	// 4. Unauthenticated non-webhook /api/ endpoint still requires sign-in
	apiReq := httptest.NewRequest(http.MethodGet, "/api/incidents", nil)
	apiW := httptest.NewRecorder()
	srv.ServeHTTP(apiW, apiReq)
	if apiW.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/incidents unauthenticated status = %d, want 401", apiW.Code)
	}

	// 5. Internal body read error does not forward raw err.Error()
	srv.config.FalcoSecret = falcoSecret
	errReq := httptest.NewRequest(http.MethodPost, "/api/webhooks/falco", failingBodyReader{err: errors.New("internal-stream-canary-9999")})
	errReq.Header.Set("X-Falco-Token", falcoSecret)
	errW := httptest.NewRecorder()
	srv.ServeHTTP(errW, errReq)
	if errW.Code != http.StatusBadRequest {
		t.Fatalf("failing body status = %d, want 400", errW.Code)
	}
	if strings.Contains(errW.Body.String(), "internal-stream-canary-9999") || !strings.Contains(errW.Body.String(), "unable to process webhook") {
		t.Fatalf("falcoWebhook leaked internal error or changed generic message: %s", errW.Body.String())
	}
}
