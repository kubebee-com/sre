package legacyserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/identity"
	"github.com/kubebee-com/sre/pkg/notifier"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/scanplan"
	"github.com/kubebee-com/sre/pkg/triage"
	"golang.org/x/oauth2"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type fakeProposalExecutor struct {
	mu       sync.Mutex
	executed []string
}

func (f *fakeProposalExecutor) Execute(_ context.Context, p *remediation.Proposal) (string, error) {
	f.mu.Lock()
	f.executed = append(f.executed, p.ID)
	f.mu.Unlock()
	return "Applied remediation plan for " + p.Namespace + "/" + p.Kind + "/" + p.Name, nil
}

type fakeProposalVerifier struct {
	mu       sync.Mutex
	verified []string
}

func (f *fakeProposalVerifier) Verify(_ context.Context, p *remediation.Proposal) (remediation.VerificationResult, error) {
	f.mu.Lock()
	f.verified = append(f.verified, p.ID)
	f.mu.Unlock()
	return remediation.VerificationResult{
		Status:  remediation.VerificationStatusVerified,
		Message: "rollout healthy after remediation",
	}, nil
}

func serveJSONAuthRequest(handler http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:1234"
	if body != "" || method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func TestE2EBarkWorkflowUninvestigatedGatedInvestigatedPushedAndAuthenticatedFlows(t *testing.T) {
	dataDir := t.TempDir()
	store, err := remediation.NewFileProposalStore(dataDir)
	if err != nil {
		t.Fatalf("NewFileProposalStore() error = %v", err)
	}
	defer store.Close()

	exec := &fakeProposalExecutor{}
	verifier := &fakeProposalVerifier{}
	engine := remediation.NewEngineWithVerificationOptions(
		nil,
		remediation.EngineOptions{
			Store:       store,
			Executor:    exec,
			WorkerCount: 1,
			QueueSize:   16,
			ProposalTTL: time.Hour,
		},
		remediation.EngineVerificationOptions{
			Verifier:            verifier,
			VerificationTimeout: 5 * time.Second,
		},
	)
	defer engine.Close()

	var barkMu sync.Mutex
	type barkPush struct {
		URL     string
		Payload map[string]interface{}
	}
	var barkPushes []barkPush

	barkSecretKey := "bark-e2e-device-key-9999"
	canarySecret := "sk-live-canary-secret-7777"
	barkNotifier := notifier.NewBarkNotifier(notifier.BarkOptions{
		URL:          "https://bark.kubeb.com/" + barkSecretKey,
		Group:        "E2E SRE",
		Sound:        "alarm",
		PublicURL:    "https://sre.kubeb.com",
		SecretValues: []string{canarySecret},
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				t.Fatalf("read Bark request body: %v", readErr)
			}
			var decoded map[string]interface{}
			if unmarshalErr := json.Unmarshal(raw, &decoded); unmarshalErr != nil {
				t.Fatalf("decode Bark payload JSON: %v", unmarshalErr)
			}
			barkMu.Lock()
			barkPushes = append(barkPushes, barkPush{URL: r.URL.String(), Payload: decoded})
			barkMu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"code":200}`)),
				Header:     make(http.Header),
			}, nil
		}),
	})

	now := time.Now().UTC()
	oomIssue := &scanner.Issue{
		ID:                    "issue-oom-checkout-api",
		Namespace:             "payments",
		Kind:                  "Pod",
		Name:                  "checkout-api-7f9b6c8d-abc12",
		TargetUID:             "uid-pod-checkout-1",
		TargetResourceVersion: "101",
		Severity:              scanner.SeverityHigh,
		Category:              scanner.CategoryOOMKilled,
		Group:                 scanner.GroupFailures,
		Summary:               "checkout-api container repeatedly OOMKilled",
		Details:               "Container memory limit 512Mi exceeded during peak batch flush; secret=" + canarySecret,
		LogsSnippet:           "fatal error: runtime: out of memory\ntoken=" + canarySecret,
		Events:                []string{"BackOff restarting failed container", "OOMKilling container app"},
		SpecSnippet:           "resources:\n  limits:\n    memory: 512Mi",
		FirstObserved:         now.Add(-5 * time.Minute),
		LastObserved:          now,
		OccurrenceCount:       4,
		AffectedResources:     []string{"payments/Pod/checkout-api-7f9b6c8d-abc12"},
		Parent:                &scanner.ResourceRef{Namespace: "payments", Kind: "Deployment", Name: "checkout-api"},
	}

	// 1. Uninvestigated rule-based fallback proposal MUST NOT trigger Bark.
	ruleProp, err := engine.CreateProposalForActor(oomIssue, &triage.Diagnosis{
		IssueID:         oomIssue.ID,
		Summary:         "Rule fallback detected OOMKilled",
		RootCause:       "Container memory exceeded",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Inspect memory usage",
		ActionType:      triage.ActionManual,
		ProposedCommand: "# manual inspection required before action",
		ConfidenceScore: 0.5,
		ProviderName:    triage.RuleBasedProviderName,
	}, "scanner")
	if err != nil {
		t.Fatalf("CreateProposalForActor(rule) error = %v", err)
	}
	if ruleProp.InvestigationComplete {
		t.Fatal("expected rule-based fallback proposal to have InvestigationComplete=false")
	}
	if err := barkNotifier.NotifyProposalCreated(context.Background(), ruleProp); !errors.Is(err, notifier.ErrProposalNotReadyForBark) {
		t.Fatalf("expected ErrProposalNotReadyForBark for rule proposal, got %v", err)
	}

	// Simulate an uninvestigated AI placeholder (InvestigationComplete=false) also rejected.
	incompleteAI := *ruleProp
	incompleteAI.InvestigationComplete = false
	incompleteAI.Diagnosis = &triage.Diagnosis{
		IssueID:         oomIssue.ID,
		Summary:         "Draft AI summary",
		RootCause:       "Draft root cause",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Draft plan",
		ActionType:      triage.ActionAgentRemediation,
		ProposedCommand: "kubectl get pods",
		ConfidenceScore: 0.6,
		ProviderName:    "claude",
		AgentHarness:    "codex",
	}
	if err := barkNotifier.NotifyProposalCreated(context.Background(), &incompleteAI); !errors.Is(err, notifier.ErrProposalNotReadyForBark) {
		t.Fatalf("expected ErrProposalNotReadyForBark when InvestigationComplete=false, got %v", err)
	}

	barkMu.Lock()
	if len(barkPushes) != 0 {
		t.Fatalf("expected 0 Bark HTTP calls before AI investigation completes, got %d", len(barkPushes))
	}
	barkMu.Unlock()

	// Reject fallback proposal so we can create the full AI-investigated proposal on same target cleanly.
	if _, err := engine.Reject(ruleProp.ID, "system", "awaiting deep AI investigation"); err != nil {
		t.Fatalf("Reject(ruleProp) error = %v", err)
	}

	// 2. Full AI-investigated proposal pushes Bark with redacted key & canonical deep link.
	aiDiag := &triage.Diagnosis{
		IssueID:          oomIssue.ID,
		Summary:          "checkout-api heap exceeds 512Mi memory limit",
		RootCause:        "JVM -Xmx768m exceeds container limit 512Mi during cache compaction.",
		Severity:         scanner.SeverityHigh,
		RemediationPlan:  "Raise Deployment checkout-api memory limit to 1024Mi in GitOps.",
		ActionType:       triage.ActionAgentRemediation,
		ProposedCommand:  "# agent-harness codex (gvisor): execute approved plan",
		ProposedCommands: []string{"kubectl -n payments set resources deployment/checkout-api --limits=memory=1024Mi", "kubectl -n payments rollout status deployment/checkout-api"},
		GitOpsPatch:      "--- a/apps/payments/deployment.yaml\n+++ b/apps/payments/deployment.yaml\n- memory: 512Mi\n+ memory: 1024Mi\n",
		VerificationPlan: "Verify rollout healthy and 0 OOMKilled events over 2m",
		RollbackPlan:     "Revert memory limit patch commit in GitOps",
		ConfidenceScore:  0.94,
		ProviderName:     "claude",
		AgentHarness:     "codex",
		SandboxRuntime:   "gvisor",
	}
	aiProp, err := engine.CreateProposalForActor(oomIssue, aiDiag, "ai-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(ai) error = %v", err)
	}
	if !aiProp.InvestigationComplete {
		t.Fatal("expected InvestigationComplete=true after AI agent harness investigation")
	}
	if err := barkNotifier.NotifyProposalCreated(context.Background(), aiProp); err != nil {
		t.Fatalf("NotifyProposalCreated(aiProp) error = %v", err)
	}

	barkMu.Lock()
	if len(barkPushes) != 1 {
		t.Fatalf("expected 1 Bark push after AI investigation, got %d", len(barkPushes))
	}
	firstPush := barkPushes[0]
	barkMu.Unlock()
	if firstPush.URL != "https://bark.kubeb.com/push" {
		t.Fatalf("first Bark URL = %q, want https://bark.kubeb.com/push", firstPush.URL)
	}
	if firstPush.Payload["device_key"] != barkSecretKey {
		t.Fatalf("Bark device_key = %v, want %q", firstPush.Payload["device_key"], barkSecretKey)
	}
	expectedDeepLink := "https://sre.kubeb.com/proposals/" + aiProp.ID
	if firstPush.Payload["url"] != expectedDeepLink {
		t.Fatalf("Bark deep link = %v, want %q", firstPush.Payload["url"], expectedDeepLink)
	}
	if bodyStr, _ := firstPush.Payload["body"].(string); !strings.Contains(bodyStr, "Root Cause:") || !strings.Contains(bodyStr, "Solution:") || strings.Contains(bodyStr, canarySecret) {
		t.Fatalf("unexpected Bark body: %q", bodyStr)
	}

	// Wire Server with APIToken auth, Bark notifier, and ReSolveProposal callback.
	var reSolveMu sync.Mutex
	var reSolveGuidance, reSolveHarness, reSolveActor string
	reSolveErr := error(nil)

	var srv *Server
	srv = NewServer(0, nil, nil, engine, notifier.NewWebhookNotifier("", "https://sre.kubeb.com"), ServerOptions{
		APIToken:         "e2e-operator-token-secret",
		RequireAPIToken:  true,
		PublicURL:        "https://sre.kubeb.com",
		Bark:             barkNotifier,
		RedactionSecrets: []string{canarySecret, barkSecretKey},
		ReSolveProposal: func(ctx context.Context, proposalID, guidance, harness, actor string) error {
			reSolveMu.Lock()
			reSolveGuidance = guidance
			reSolveHarness = harness
			reSolveActor = actor
			reSolveMu.Unlock()
			if reSolveErr != nil {
				return reSolveErr
			}
			revisedDiag := &triage.Diagnosis{
				IssueID:          oomIssue.ID,
				Summary:          "Scale checkout-api and cap Xmx while raising limit to 1024Mi",
				RootCause:        "JVM -Xmx768m exceeds 512Mi container limit under concurrent load.",
				Severity:         scanner.SeverityHigh,
				RemediationPlan:  "Apply operator-guided scaling (3 replicas) + 1024Mi limit with readiness gate.",
				ActionType:       triage.ActionAgentRemediation,
				ProposedCommand:  "# agent-harness agy (gvisor): scale and raise memory limit",
				ProposedCommands: []string{"kubectl -n payments scale deployment/checkout-api --replicas=3", "kubectl -n payments set resources deployment/checkout-api --limits=memory=1024Mi"},
				GitOpsPatch:      "--- a/apps/payments/deployment.yaml\n+++ b/apps/payments/deployment.yaml\n+ replicas: 3\n+ memory: 1024Mi\n",
				VerificationPlan: "Verify 3/3 replicas Ready",
				RollbackPlan:     "Restore replicas=2 and memory=512Mi",
				ConfidenceScore:  0.97,
				ProviderName:     "claude",
				AgentHarness:     harness,
				SandboxRuntime:   "gvisor",
			}
			revised, reviseErr := engine.ReviseProposal(proposalID, "agent:"+harness, revisedDiag, true)
			if reviseErr != nil {
				return reviseErr
			}
			return barkNotifier.NotifyProposalCreated(ctx, revised)
		},
	})
	srv.UpdateScanResults([]*scanner.Issue{oomIssue})
	h := testHandler(t, srv)

	// 3. Unauthenticated access MUST be rejected across all protected endpoints & JSON deep links.
	for _, tc := range []struct {
		method string
		path   string
		accept string
	}{
		{http.MethodGet, "/api/proposals/" + aiProp.ID, ""},
		{http.MethodPost, "/api/proposals/" + aiProp.ID + "/approve", ""},
		{http.MethodPost, "/api/proposals/" + aiProp.ID + "/suggest", ""},
		{http.MethodPost, "/api/proposals/" + aiProp.ID + "/ignore", ""},
		{http.MethodGet, "/api/suppressions", ""},
		{http.MethodGet, "/proposals/" + aiProp.ID, "application/json"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		if tc.accept != "" {
			req.Header.Set("Accept", tc.accept)
		}
		if tc.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s (Accept=%q) status = %d, want 401", tc.method, tc.path, tc.accept, rr.Code)
		}
	}

	// Unauthenticated browser navigation GET /proposals/{id} returns auth shell ONLY (zero proposal data).
	browserUnauthReq := httptest.NewRequest(http.MethodGet, "/proposals/"+aiProp.ID, nil)
	browserUnauthReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	browserUnauthRR := httptest.NewRecorder()
	h.ServeHTTP(browserUnauthRR, browserUnauthReq)
	if browserUnauthRR.Code != http.StatusOK {
		t.Fatalf("unauthenticated browser GET /proposals/%s status = %d, want 200", aiProp.ID, browserUnauthRR.Code)
	}
	unauthHTML := browserUnauthRR.Body.String()
	if !strings.Contains(unauthHTML, "bootstrap-token") {
		t.Fatalf("expected bootstrap login shell for unauthenticated browser visit")
	}
	for _, sensitive := range []string{aiProp.ID, "checkout-api", "JVM -Xmx768m", canarySecret, barkSecretKey} {
		if strings.Contains(unauthHTML, sensitive) {
			t.Fatalf("unauthenticated bootstrap HTML leaked %q", sensitive)
		}
	}

	// 4. Authenticated GET /proposals/{id} + GET /api/proposals/{id} expose redacted root cause, evidence, diff/plan.
	token := "e2e-operator-token-secret"
	authPageRR := serveTestRequest(h, http.MethodGet, "/proposals/"+aiProp.ID, "", token)
	if authPageRR.Code != http.StatusOK || !strings.Contains(authPageRR.Body.String(), `id="proposal-detail-panel"`) {
		t.Fatalf("authenticated GET /proposals/%s did not serve full console UI (status=%d)", aiProp.ID, authPageRR.Code)
	}

	detailRR := serveTestRequest(h, http.MethodGet, "/api/proposals/"+aiProp.ID, "", token)
	if detailRR.Code != http.StatusOK {
		t.Fatalf("authenticated GET /api/proposals/%s status = %d, body=%s", aiProp.ID, detailRR.Code, detailRR.Body.String())
	}
	if strings.Contains(detailRR.Body.String(), canarySecret) || strings.Contains(detailRR.Body.String(), barkSecretKey) {
		t.Fatalf("GET /api/proposals detail leaked secret: %s", detailRR.Body.String())
	}
	var detailPayload struct {
		Proposal    *remediation.SanitizedProposal `json:"proposal"`
		Evidence    map[string]interface{}         `json:"evidence"`
		DiffPlan    map[string]interface{}         `json:"diff_plan"`
		AuditEvents []remediation.AuditEvent       `json:"audit_events"`
		Actions     map[string]bool                `json:"actions"`
	}
	if err := json.Unmarshal(detailRR.Body.Bytes(), &detailPayload); err != nil {
		t.Fatalf("decode detail payload: %v", err)
	}
	if detailPayload.Proposal == nil || detailPayload.Proposal.ID != aiProp.ID || !detailPayload.Actions["can_approve"] || !detailPayload.Actions["can_suggest"] || !detailPayload.Actions["can_ignore"] {
		t.Fatalf("unexpected proposal/actions in detail response: %+v", detailPayload)
	}
	if patch, _ := detailPayload.DiffPlan["gitops_patch"].(string); !strings.Contains(patch, "1024Mi") {
		t.Fatalf("detail diff_plan missing gitops_patch: %#v", detailPayload.DiffPlan)
	}
	if logs, _ := detailPayload.Evidence["logs_snippet"].(string); !strings.Contains(logs, "out of memory") {
		t.Fatalf("detail evidence missing logs_snippet: %#v", detailPayload.Evidence)
	}

	// Verify /api/config returns masked Bark URL without raw device key.
	cfgRR := serveTestRequest(h, http.MethodGet, "/api/config", "", token)
	if cfgRR.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d", cfgRR.Code)
	}
	if strings.Contains(cfgRR.Body.String(), barkSecretKey) || !strings.Contains(cfgRR.Body.String(), "•••9999") {
		t.Fatalf("GET /api/config unexpected Bark masking: %s", cfgRR.Body.String())
	}

	// 5. Suggest different action -> captures guidance -> triggers AI re-solve -> revises -> re-notifies Bark.
	suggestReqBody := `{"guidance":"Scale to 3 replicas and increase memory to 1024Mi","harness":"agy"}`
	suggestRR := serveJSONAuthRequest(h, http.MethodPost, "/api/proposals/"+aiProp.ID+"/suggest", suggestReqBody, token)
	if suggestRR.Code != http.StatusOK {
		t.Fatalf("POST /api/proposals/%s/suggest status = %d, body=%s", aiProp.ID, suggestRR.Code, suggestRR.Body.String())
	}
	reSolveMu.Lock()
	if reSolveGuidance != "Scale to 3 replicas and increase memory to 1024Mi" || reSolveHarness != "agy" || reSolveActor == "" {
		t.Fatalf("unexpected ReSolveProposal args: guidance=%q harness=%q actor=%q", reSolveGuidance, reSolveHarness, reSolveActor)
	}
	reSolveMu.Unlock()

	barkMu.Lock()
	if len(barkPushes) != 2 {
		t.Fatalf("expected 2nd Bark push after AI revision completed, got %d", len(barkPushes))
	}
	secondTitle, _ := barkPushes[1].Payload["title"].(string)
	secondBody, _ := barkPushes[1].Payload["body"].(string)
	barkMu.Unlock()
	if !strings.Contains(secondTitle, "[Rev 2]") || !strings.Contains(secondBody, "3 replicas") {
		t.Fatalf("expected revised Bark notification content, got title=%q body=%q", secondTitle, secondBody)
	}

	// Detail endpoint now reflects SolutionRevision=2 and archived revision history.
	revisedDetailRR := serveTestRequest(h, http.MethodGet, "/api/proposals/"+aiProp.ID, "", token)
	if revisedDetailRR.Code != http.StatusOK {
		t.Fatalf("GET revised detail status = %d", revisedDetailRR.Code)
	}
	var revisedDetail struct {
		Proposal *remediation.SanitizedProposal `json:"proposal"`
	}
	if err := json.Unmarshal(revisedDetailRR.Body.Bytes(), &revisedDetail); err != nil {
		t.Fatalf("decode revised detail: %v", err)
	}
	if revisedDetail.Proposal.SolutionRevision != 2 || len(revisedDetail.Proposal.Revisions) != 1 || revisedDetail.Proposal.Status != remediation.StatusPending {
		t.Fatalf("unexpected revised proposal state: rev=%d history=%d status=%s",
			revisedDetail.Proposal.SolutionRevision, len(revisedDetail.Proposal.Revisions), revisedDetail.Proposal.Status)
	}

	// 6. Approve executes plan via Executor and verifies via Verifier.
	approveRR := serveTestRequest(h, http.MethodPost, "/api/proposals/"+aiProp.ID+"/approve", "", token)
	if approveRR.Code != http.StatusOK {
		t.Fatalf("POST /api/proposals/%s/approve status = %d, body=%s", aiProp.ID, approveRR.Code, approveRR.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, ok := engine.GetProposal(aiProp.ID)
		if ok && current.Status == remediation.StatusCompleted && current.VerificationStatus == remediation.VerificationStatusVerified {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proposal %s did not reach COMPLETED+VERIFIED in time: %+v", aiProp.ID, current)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 7. Ignore transitions to IGNORED, persists SuppressionRule across store reload, blocks repeats, and supports delete.
	noiseIssue := &scanner.Issue{
		ID:                    "issue-noise-cron-1",
		Namespace:             "batch",
		Kind:                  "Pod",
		Name:                  "nightly-sync-2891000-xyz99",
		TargetUID:             "uid-pod-cron-1",
		TargetResourceVersion: "55",
		Severity:              scanner.SeverityMedium,
		Category:              scanner.CategoryPodFailed,
		Summary:               "nightly-sync exited non-zero during backup window",
		Parent:                &scanner.ResourceRef{Namespace: "batch", Kind: "CronJob", Name: "nightly-sync"},
	}
	noiseDiag := &triage.Diagnosis{
		IssueID:         noiseIssue.ID,
		Summary:         "CronJob pod exited 1",
		RootCause:       "Upstream backup window lock",
		Severity:        scanner.SeverityMedium,
		RemediationPlan: "Delete failed pod",
		ActionType:      triage.ActionDeleteFailedPod,
		ProposedCommand: "kubectl delete pod nightly-sync-2891000-xyz99 -n batch",
		ConfidenceScore: 0.85,
		ProviderName:    "claude",
		AgentHarness:    "codex",
	}
	noiseProp, err := engine.CreateProposalForActor(noiseIssue, noiseDiag, "ai-solver")
	if err != nil {
		t.Fatalf("CreateProposalForActor(noise) error = %v", err)
	}

	ignoreRR := serveJSONAuthRequest(h, http.MethodPost, "/api/proposals/"+noiseProp.ID+"/ignore", `{"reason":"Expected maintenance window","ttl":"24h"}`, token)
	if ignoreRR.Code != http.StatusOK {
		t.Fatalf("POST /api/proposals/%s/ignore status = %d, body=%s", noiseProp.ID, ignoreRR.Code, ignoreRR.Body.String())
	}
	var ignoreResp struct {
		Proposal          *remediation.SanitizedProposal `json:"proposal"`
		Suppressed        bool                           `json:"suppressed"`
		SuppressionRuleID string                         `json:"suppression_rule_id"`
	}
	if err := json.Unmarshal(ignoreRR.Body.Bytes(), &ignoreResp); err != nil {
		t.Fatalf("decode ignore response: %v", err)
	}
	if !ignoreResp.Suppressed || ignoreResp.SuppressionRuleID == "" || ignoreResp.Proposal.Status != remediation.StatusIgnored {
		t.Fatalf("unexpected ignore response: %+v", ignoreResp)
	}

	// Repeat pod occurrence from the same CronJob controller is blocked by suppression.
	repeatNoiseIssue := &scanner.Issue{
		ID:                    "issue-noise-cron-2",
		Namespace:             "batch",
		Kind:                  "Pod",
		Name:                  "nightly-sync-2891005-qwert",
		TargetUID:             "uid-pod-cron-2",
		TargetResourceVersion: "56",
		Severity:              scanner.SeverityMedium,
		Category:              scanner.CategoryPodFailed,
		Summary:               "nightly-sync exited non-zero again",
		Parent:                &scanner.ResourceRef{Namespace: "batch", Kind: "CronJob", Name: "nightly-sync"},
	}
	repeatNoiseDiag := *noiseDiag
	repeatNoiseDiag.IssueID = repeatNoiseIssue.ID
	if _, err := engine.CreateProposalForActor(repeatNoiseIssue, &repeatNoiseDiag, "scanner"); !errors.Is(err, remediation.ErrProposalSuppressed) {
		t.Fatalf("expected ErrProposalSuppressed on repeat controller issue, got %v", err)
	}

	// Close initial store/engine to release exclusive directory lock, then reload from disk.
	_ = engine.Close()
	_ = store.Close()

	reloadedStore, err := remediation.NewFileProposalStore(dataDir)
	if err != nil {
		t.Fatalf("reload FileProposalStore error = %v", err)
	}
	defer reloadedStore.Close()
	reloadedEngine := remediation.NewEngineWithStore(nil, reloadedStore)
	defer reloadedEngine.Close()
	if !reloadedEngine.IsIssueSuppressed(repeatNoiseIssue) {
		t.Fatal("expected suppression rule to persist across FileProposalStore reload")
	}

	// List & delete suppression via API against reloaded engine.
	reloadedSrv := NewServer(0, nil, nil, reloadedEngine, nil, ServerOptions{
		APIToken:        token,
		RequireAPIToken: true,
	})
	reloadedH := testHandler(t, reloadedSrv)
	listSupRR := serveTestRequest(reloadedH, http.MethodGet, "/api/suppressions", "", token)
	if listSupRR.Code != http.StatusOK || !strings.Contains(listSupRR.Body.String(), ignoreResp.SuppressionRuleID) {
		t.Fatalf("GET /api/suppressions status=%d body=%s", listSupRR.Code, listSupRR.Body.String())
	}
	delSupRR := serveTestRequest(reloadedH, http.MethodDelete, "/api/suppressions/"+ignoreResp.SuppressionRuleID, "", token)
	if delSupRR.Code != http.StatusOK {
		t.Fatalf("DELETE /api/suppressions/%s status=%d body=%s", ignoreResp.SuppressionRuleID, delSupRR.Code, delSupRR.Body.String())
	}
	if reloadedEngine.IsIssueSuppressed(repeatNoiseIssue) {
		t.Fatal("expected IsIssueSuppressed=false after deleting suppression rule")
	}
}

func TestBarkRuntimeConfigAPIAndSSRFRejection(t *testing.T) {
	testHits := 0
	bn := notifier.NewBarkNotifier(notifier.BarkOptions{
		PublicURL: "https://sre.kubeb.com",
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			testHits++
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"code":200}`)),
				Header:     make(http.Header),
			}, nil
		}),
	})
	srv := NewServer(0, nil, nil, nil, notifier.NewWebhookNotifier("", "https://sre.kubeb.com"), ServerOptions{
		APIToken: "config-token",
		Bark:     bn,
	})
	h := testHandler(t, srv)

	// Save valid HTTPS Bark URL.
	rr := serveJSONAuthRequest(h, http.MethodPost, "/api/config", `{"bark_url":"https://bark.kubeb.com/device-token-secret-4321","bark_group":"Cluster Alerts"}`, "config-token")
	if rr.Code != http.StatusOK {
		t.Fatalf("POST valid bark config status=%d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "device-token-secret-4321") || !strings.Contains(rr.Body.String(), "•••4321") {
		t.Fatalf("POST /api/config exposed or failed to mask Bark key: %s", rr.Body.String())
	}

	// SSRF URL MUST be rejected and keep prior valid target intact.
	ssrfRR := serveJSONAuthRequest(h, http.MethodPost, "/api/config", `{"bark_url":"http://169.254.169.254/latest/meta-data"}`, "config-token")
	if ssrfRR.Code != http.StatusBadRequest {
		t.Fatalf("POST SSRF bark_url status=%d, want 400", ssrfRR.Code)
	}

	// Leave-blank-to-keep preserves working Bark target.
	keepRR := serveJSONAuthRequest(h, http.MethodPost, "/api/config", `{"bark_url":"","bark_sound":"glass"}`, "config-token")
	if keepRR.Code != http.StatusOK || !strings.Contains(keepRR.Body.String(), `"bark_configured":true`) {
		t.Fatalf("POST leave-blank-to-keep status=%d body=%s", keepRR.Code, keepRR.Body.String())
	}

	// Send Bark test ping.
	testRR := serveJSONAuthRequest(h, http.MethodPost, "/api/notify/test", `{"channel":"bark"}`, "config-token")
	if testRR.Code != http.StatusOK || testHits != 1 {
		t.Fatalf("POST /api/notify/test bark status=%d hits=%d body=%s", testRR.Code, testHits, testRR.Body.String())
	}

	// Explicit clear removes Bark target.
	clearRR := serveJSONAuthRequest(h, http.MethodPost, "/api/config", `{"clear_bark_url":true,"clear_bark_device_keys":true}`, "config-token")
	if clearRR.Code != http.StatusOK || !strings.Contains(clearRR.Body.String(), `"bark_configured":false`) {
		t.Fatalf("POST clear_bark_url status=%d body=%s", clearRR.Code, clearRR.Body.String())
	}
}

func TestOIDCDeepLinkPreservationAndOpenRedirectGuard(t *testing.T) {
	// Validate sanitizeOIDCReturnTo prevents open redirects while preserving deep links.
	cases := []struct {
		in   string
		want string
	}{
		{"/proposals/prop-123", "/proposals/prop-123"},
		{"/#proposal=prop-123", "/#proposal=prop-123"},
		{"//evil.example/steal", "/"},
		{"https://evil.example/steal", "/"},
		{`/\evil.example`, "/"},
		{"/proposals/bad\r\nHeader: inject", "/"},
		{"", "/"},
	}
	for _, tc := range cases {
		if got := sanitizeOIDCReturnTo(tc.in); got != tc.want {
			t.Fatalf("sanitizeOIDCReturnTo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Verify /auth/login captures ?next=/proposals/prop-e2e-99 in challenge state.
	auth := &oidcAuthenticator{
		issuer:    "https://sso.kubeb.com/realms/infra",
		clientID:  "sre-ui",
		publicURL: "https://sre.kubeb.com",
		scopes:    []string{"openid", "email", "profile"},
		verifier:  &identity.OIDCVerifier{},
		oauthCfg: &oauth2.Config{
			ClientID:     "sre-ui",
			ClientSecret: "oidc-client-secret",
			RedirectURL:  "https://sre.kubeb.com/auth/callback",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://sso.kubeb.com/realms/infra/protocol/openid-connect/auth",
				TokenURL: "https://sso.kubeb.com/realms/infra/protocol/openid-connect/token",
			},
			Scopes: []string{"openid", "email", "profile"},
		},
		challenges: make(map[string]loginChallenge),
		sessions:   make(map[string]browserSession),
	}

	srv := NewServer(0, nil, nil, nil, nil, ServerOptions{
		PublicURL: "https://sre.kubeb.com",
	})
	srv.oidcAuth = auth
	h := testHandler(t, srv)

	// Login with deep-link next param.
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login?next="+url.QueryEscape("/proposals/prop-e2e-99"), nil)
	loginRR := httptest.NewRecorder()
	h.ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusSeeOther {
		t.Fatalf("GET /auth/login status = %d, want 303", loginRR.Code)
	}
	authLoc, err := url.Parse(loginRR.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	state := authLoc.Query().Get("state")
	if state == "" {
		t.Fatal("missing OIDC state in redirect Location")
	}
	auth.mu.Lock()
	ch := auth.challenges[state]
	auth.mu.Unlock()
	if ch.returnTo != "/proposals/prop-e2e-99" {
		t.Fatalf("loginChallenge returnTo = %q, want /proposals/prop-e2e-99", ch.returnTo)
	}

	// Open redirect attempt falls back to "/".
	evilReq := httptest.NewRequest(http.MethodGet, "/auth/login?next="+url.QueryEscape("https://evil.example/phish"), nil)
	evilRR := httptest.NewRecorder()
	h.ServeHTTP(evilRR, evilReq)
	evilLoc, _ := url.Parse(evilRR.Header().Get("Location"))
	evilState := evilLoc.Query().Get("state")
	auth.mu.Lock()
	evilCh := auth.challenges[evilState]
	auth.mu.Unlock()
	if evilCh.returnTo != "/" {
		t.Fatalf("unsafe next redirect produced returnTo = %q, want /", evilCh.returnTo)
	}

	// With active OIDC session cookie, browser GET /proposals/prop-e2e-99 serves full console UI.
	sid := identity.NewID()
	auth.mu.Lock()
	auth.sessions[sid] = browserSession{
		principal: identity.Principal{
			ID:        identity.NewID(),
			Issuer:    auth.issuer,
			Email:     "sre-oncall@kubeb.com",
			IssuedAt:  time.Now(),
			ExpiresAt: time.Now().Add(15 * time.Minute),
		},
		expires: time.Now().Add(15 * time.Minute),
	}
	auth.mu.Unlock()

	authDeepReq := httptest.NewRequest(http.MethodGet, "/proposals/prop-e2e-99", nil)
	authDeepReq.Header.Set("Accept", "text/html")
	authDeepReq.AddCookie(&http.Cookie{Name: "sre-session", Value: sid})
	authDeepRR := httptest.NewRecorder()
	h.ServeHTTP(authDeepRR, authDeepReq)
	if authDeepRR.Code != http.StatusOK || !bytes.Contains(authDeepRR.Body.Bytes(), []byte(`id="proposal-detail-panel"`)) {
		t.Fatalf("authenticated OIDC GET /proposals/prop-e2e-99 failed: status=%d", authDeepRR.Code)
	}
}

type deadlineRecordingWriter struct {
	http.ResponseWriter
	deadline time.Time
	called   bool
}

func (d *deadlineRecordingWriter) SetWriteDeadline(t time.Time) error {
	d.called = true
	d.deadline = t
	return nil
}

func TestSolveEndpointExtendsWriteDeadlinePastServerTimeout(t *testing.T) {
	solverTimeout := 3 * time.Minute
	runner := &stubAgentRunner{
		cfg: agentharness.Config{
			Enabled:          true,
			DefaultHarness:   agentharness.HarnessCodex,
			SandboxMode:      agentharness.SandboxModeK8sJob,
			RuntimeClassName: "gvisor",
			Timeout:          solverTimeout,
		},
	}
	engine := remediation.NewEngine(nil)
	defer engine.Close()

	srv := NewServer(0, nil, nil, engine, nil, ServerOptions{
		APIToken:        "deadline-token",
		RequireAPIToken: true,
		AgentSolver:     runner,
	})
	issue := &scanner.Issue{
		ID:        "issue-deadline-check",
		Namespace: "payments",
		Kind:      "Service",
		Name:      "api",
		Category:  scanner.CategoryServicePortMismatch,
		Severity:  scanner.SeverityHigh,
		Summary:   "test write deadline extension",
	}
	srv.SetActiveIssues([]*scanner.Issue{issue})
	h := testHandler(t, srv)

	before := time.Now()
	rr := httptest.NewRecorder()
	rec := &deadlineRecordingWriter{ResponseWriter: rr}
	req := httptest.NewRequest(http.MethodPost, "/api/issues/issue-deadline-check/solve", nil)
	req.Header.Set("Authorization", "Bearer deadline-token")
	h.ServeHTTP(rec, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/issues/.../solve status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if !rec.called {
		t.Fatal("expected apiErrorCaptureWriter.Unwrap() + SetWriteDeadline to be invoked")
	}
	wantMin := before.Add(solverTimeout + 10*time.Second)
	if rec.deadline.Before(wantMin) {
		t.Fatalf("extended write deadline = %v, want >= %v", rec.deadline, wantMin)
	}
}

func TestConfigPreconfiguredBarkLanAndProxyActivation(t *testing.T) {
	engine := remediation.NewEngine(nil)
	defer engine.Close()

	const proxyURL = "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888"
	const deviceKey = "lan-secret-device-key-999"

	srv := NewServer(0, nil, nil, engine, nil, ServerOptions{
		APIToken:        "config-token",
		RequireAPIToken: true,
		BarkURL:         "http://bark.bark.svc.cluster.local:8080",
		BarkProxyURL:    proxyURL,
		BarkGroup:       "Kubebee SRE",
	})
	h := testHandler(t, srv)

	getReq := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	getReq.Header.Set("Authorization", "Bearer config-token")
	getRR := httptest.NewRecorder()
	h.ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d, body = %s", getRR.Code, getRR.Body.String())
	}
	var initial struct {
		BarkConfigured       bool     `json:"bark_configured"`
		BarkURLDisplay       string   `json:"bark_url_display"`
		BarkServerURLDisplay string   `json:"bark_server_url_display"`
		BarkProxyURLDisplay  string   `json:"bark_proxy_url_display"`
		BarkTargets          []string `json:"bark_targets"`
	}
	if err := json.Unmarshal(getRR.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode initial config: %v", err)
	}
	if initial.BarkConfigured {
		t.Fatalf("expected bark_configured=false before keys are added")
	}
	if initial.BarkURLDisplay != "" || len(initial.BarkTargets) != 0 {
		t.Fatalf("expected empty bark_url_display/bark_targets before keys are added, got %q / %v", initial.BarkURLDisplay, initial.BarkTargets)
	}
	if initial.BarkServerURLDisplay != "http://bark.bark.svc.cluster.local:8080" {
		t.Fatalf("bark_server_url_display = %q, want http://bark.bark.svc.cluster.local:8080", initial.BarkServerURLDisplay)
	}
	if initial.BarkProxyURLDisplay != proxyURL {
		t.Fatalf("bark_proxy_url_display = %q, want %q", initial.BarkProxyURLDisplay, proxyURL)
	}

	// Supply only device keys via /api/config: preconfigured server + proxy stay intact and delivery activates.
	postReq := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{"bark_device_keys":["`+deviceKey+`"]}`))
	postReq.Header.Set("Authorization", "Bearer config-token")
	postReq.Header.Set("Content-Type", "application/json")
	postRR := httptest.NewRecorder()
	h.ServeHTTP(postRR, postReq)
	if postRR.Code != http.StatusOK {
		t.Fatalf("POST /api/config (keys) status = %d, body = %s", postRR.Code, postRR.Body.String())
	}
	if strings.Contains(postRR.Body.String(), deviceKey) {
		t.Fatalf("device key leaked in POST /api/config response: %s", postRR.Body.String())
	}
	var updated struct {
		BarkConfigured       bool     `json:"bark_configured"`
		BarkServerURLDisplay string   `json:"bark_server_url_display"`
		BarkProxyURLDisplay  string   `json:"bark_proxy_url_display"`
		BarkTargets          []string `json:"bark_targets"`
	}
	if err := json.Unmarshal(postRR.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated config: %v", err)
	}
	if !updated.BarkConfigured {
		t.Fatalf("expected bark_configured=true after supplying keys")
	}
	if updated.BarkProxyURLDisplay != proxyURL {
		t.Fatalf("bark_proxy_url_display = %q after key update, want %q", updated.BarkProxyURLDisplay, proxyURL)
	}
	if len(updated.BarkTargets) != 1 || !strings.HasPrefix(updated.BarkTargets[0], "http://bark.bark.svc.cluster.local:8080/") {
		t.Fatalf("unexpected bark_targets = %v", updated.BarkTargets)
	}

	// Reject disallowed proxy URL (e.g. raw LAN IP).
	badProxyReq := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{"bark_proxy_url":"http://192.168.8.8:8888"}`))
	badProxyReq.Header.Set("Authorization", "Bearer config-token")
	badProxyReq.Header.Set("Content-Type", "application/json")
	badProxyRR := httptest.NewRecorder()
	h.ServeHTTP(badProxyRR, badProxyReq)
	if badProxyRR.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/config invalid proxy status = %d, want 400", badProxyRR.Code)
	}

	// Clearing proxy URL explicitly removes it without dropping targets.
	clearProxyReq := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{"clear_bark_proxy_url":true}`))
	clearProxyReq.Header.Set("Authorization", "Bearer config-token")
	clearProxyReq.Header.Set("Content-Type", "application/json")
	clearProxyRR := httptest.NewRecorder()
	h.ServeHTTP(clearProxyRR, clearProxyReq)
	if clearProxyRR.Code != http.StatusOK {
		t.Fatalf("POST /api/config clear proxy status = %d, body = %s", clearProxyRR.Code, clearProxyRR.Body.String())
	}
	var cleared struct {
		BarkConfigured      bool   `json:"bark_configured"`
		BarkProxyURLDisplay string `json:"bark_proxy_url_display"`
	}
	if err := json.Unmarshal(clearProxyRR.Body.Bytes(), &cleared); err != nil {
		t.Fatalf("decode cleared config: %v", err)
	}
	if !cleared.BarkConfigured || cleared.BarkProxyURLDisplay != "" {
		t.Fatalf("unexpected cleared config: %+v", cleared)
	}
}

type slowDeadlineScanner struct {
	delay time.Duration
}

func (s *slowDeadlineScanner) sleep(ctx context.Context) error {
	if s.delay <= 0 {
		return nil
	}
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *slowDeadlineScanner) Scan(ctx context.Context, _ string) ([]*scanner.Issue, error) {
	if err := s.sleep(ctx); err != nil {
		return nil, err
	}
	return []*scanner.Issue{{
		ID:        "issue-slow-scan",
		Namespace: "ops",
		Kind:      "Pod",
		Name:      "worker",
		Severity:  scanner.SeverityMedium,
		Category:  scanner.CategoryCrashLoop,
		Summary:   "slow scan completed",
	}}, nil
}

func (s *slowDeadlineScanner) ScanWithPlan(ctx context.Context, _ scanplan.Plan) (*scanner.ScanReport, error) {
	if err := s.sleep(ctx); err != nil {
		return nil, err
	}
	return &scanner.ScanReport{SchemaVersion: scanplan.SchemaVersion, Issues: []*scanner.Issue{}}, nil
}

func (s *slowDeadlineScanner) GetAnalyzers() []scanner.AnalyzerInfo { return nil }
func (s *slowDeadlineScanner) GetPodCleaner() *scanner.PodCleaner   { return nil }
func (s *slowDeadlineScanner) History() scanner.HistoryStore        { return nil }
func (s *slowDeadlineScanner) QueryResource(ctx context.Context, _, _, _ string) (interface{}, error) {
	if err := s.sleep(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"kind": "Pod", "name": "worker"}, nil
}

type slowDeadlineChatProvider struct {
	delay time.Duration
}

func (p *slowDeadlineChatProvider) Name() string { return "slow-chat-provider" }
func (p *slowDeadlineChatProvider) Diagnose(context.Context, *scanner.Issue) (*triage.Diagnosis, error) {
	return nil, nil
}
func (p *slowDeadlineChatProvider) Explain(ctx context.Context, _ string, _ *scanner.Issue) (string, error) {
	timer := time.NewTimer(p.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return "slow chat reply completed", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestScanAndChatEndpointsExtendWriteDeadlinePastHTTPServerTimeout(t *testing.T) {
	const slowOpDelay = 160 * time.Millisecond
	const serverWriteTimeout = 60 * time.Millisecond

	engine := remediation.NewEngine(nil)
	defer engine.Close()

	srv := NewServer(
		0,
		&slowDeadlineScanner{delay: slowOpDelay},
		&slowDeadlineChatProvider{delay: slowOpDelay},
		engine,
		nil,
		ServerOptions{
			APIToken:        "deadline-scan-token",
			RequireAPIToken: true,
		},
	)
	handler := testHandler(t, srv)

	// Part A: Real TCP http.Server with WriteTimeout=60ms must not drop connections for 160ms scans/chats/queries.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	httpSrv := &http.Server{
		Handler:           newRequestTracker(handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       10 * time.Second,
	}
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	defer func() {
		_ = httpSrv.Close()
	}()

	baseURL := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	doAuthedPost := func(path, body string) {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, reqErr := http.NewRequest(http.MethodPost, baseURL+path, bodyReader)
		if reqErr != nil {
			t.Fatalf("new request %s: %v", path, reqErr)
		}
		req.Header.Set("Authorization", "Bearer deadline-scan-token")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, respErr := client.Do(req)
		if respErr != nil {
			t.Fatalf("POST %s failed past WriteTimeout (%s): %v", path, serverWriteTimeout, respErr)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST %s status = %d, body = %s", path, resp.StatusCode, string(raw))
		}
	}

	doAuthedPost("/api/scan", "")
	doAuthedPost("/api/v1/scan", `{}`)
	doAuthedPost("/api/chat", `{"message":"diagnose"}`)

	// Create a chat session then exercise slow /messages and /query past WriteTimeout.
	createReq, err := http.NewRequest(http.MethodPost, baseURL+"/api/chat/sessions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("new session request: %v", err)
	}
	createReq.Header.Set("Authorization", "Bearer deadline-scan-token")
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatalf("POST /api/chat/sessions: %v", err)
	}
	createBody, _ := io.ReadAll(createResp.Body)
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/chat/sessions status = %d, body = %s", createResp.StatusCode, string(createBody))
	}
	var created chatSessionResponse
	if err := json.Unmarshal(createBody, &created); err != nil || created.Session == nil {
		t.Fatalf("decode session response: %v body=%s", err, string(createBody))
	}
	doAuthedPost("/api/chat/sessions/"+created.Session.ID+"/messages", `{"message":"explain slow"}`)
	doAuthedPost("/api/chat/sessions/"+created.Session.ID+"/query", `{"tool":"resource.get","request":{"resource":"pod","namespace":"ops","name":"worker"}}`)

	// Part B: Verify exact extended WriteDeadline timestamps via ResponseController + Unwrap.
	fastSrv := NewServer(
		0,
		&slowDeadlineScanner{delay: 0},
		&slowDeadlineChatProvider{delay: 0},
		engine,
		nil,
		ServerOptions{
			APIToken:        "deadline-scan-token",
			RequireAPIToken: true,
		},
	)
	fastHandler := testHandler(t, fastSrv)

	checkRecordedDeadline := func(path, body string, wantMinDelta time.Duration) string {
		t.Helper()
		before := time.Now()
		rr := httptest.NewRecorder()
		rec := &deadlineRecordingWriter{ResponseWriter: rr}
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req := httptest.NewRequest(http.MethodPost, path, bodyReader)
		req.Header.Set("Authorization", "Bearer deadline-scan-token")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		fastHandler.ServeHTTP(rec, req)
		if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
			t.Fatalf("%s status = %d, body = %s", path, rr.Code, rr.Body.String())
		}
		if !rec.called {
			t.Fatalf("%s did not invoke SetWriteDeadline", path)
		}
		wantMin := before.Add(wantMinDelta)
		if rec.deadline.Before(wantMin) {
			t.Fatalf("%s extended deadline = %v, want >= %v", path, rec.deadline, wantMin)
		}
		return rr.Body.String()
	}

	checkRecordedDeadline("/api/scan", "", scanplan.MaxScanTimeout+10*time.Second)
	checkRecordedDeadline("/api/v1/scan", `{"timeout":"2m"}`, 2*time.Minute+10*time.Second)
	checkRecordedDeadline("/api/chat", `{"message":"check"}`, defaultChatHandlerTimeout+10*time.Second)
	sessCreateRR := serveJSONAuthRequest(fastHandler, http.MethodPost, "/api/chat/sessions", `{}`, "deadline-scan-token")
	if sessCreateRR.Code != http.StatusCreated {
		t.Fatalf("create fast session status=%d body=%s", sessCreateRR.Code, sessCreateRR.Body.String())
	}
	var fastSess chatSessionResponse
	if err := json.Unmarshal(sessCreateRR.Body.Bytes(), &fastSess); err != nil || fastSess.Session == nil {
		t.Fatalf("decode fast session: %v", err)
	}
	checkRecordedDeadline("/api/chat/sessions/"+fastSess.Session.ID+"/messages", `{"message":"msg"}`, defaultChatHandlerTimeout+10*time.Second)
	checkRecordedDeadline("/api/chat/sessions/"+fastSess.Session.ID+"/query", `{"tool":"resource.get","request":{"resource":"pod","namespace":"ops","name":"worker"}}`, defaultChatHandlerTimeout+10*time.Second)
}

type blockingProposalExecutor struct {
	started chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (b *blockingProposalExecutor) Execute(ctx context.Context, _ *remediation.Proposal) (string, error) {
	b.once.Do(func() { close(b.started) })
	select {
	case <-b.unblock:
		return "executed after unblock", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestApproveAndIgnoreStayAsyncNonBlockingUnderSlowExecutor(t *testing.T) {
	exec := &blockingProposalExecutor{
		started: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	defer func() {
		select {
		case <-exec.unblock:
		default:
			close(exec.unblock)
		}
	}()

	engine := remediation.NewEngineWithVerificationOptions(
		nil,
		remediation.EngineOptions{
			Store:       remediation.NewMemoryProposalStore(),
			Executor:    exec,
			WorkerCount: 1,
			QueueSize:   8,
			ProposalTTL: time.Hour,
		},
		remediation.EngineVerificationOptions{},
	)
	defer engine.Close()

	makeProp := func(id string) *remediation.Proposal {
		issue := &scanner.Issue{
			ID:        "issue-" + id,
			Namespace: "payments",
			Kind:      "Deployment",
			Name:      "api-" + id,
			Severity:  scanner.SeverityHigh,
			Category:  scanner.CategoryCrashLoop,
			Summary:   "test async approval",
		}
		p, err := engine.CreateProposalForActor(issue, &triage.Diagnosis{
			IssueID:         issue.ID,
			Summary:         "Runbook check",
			RootCause:       "Transient failure",
			Severity:        scanner.SeverityHigh,
			RemediationPlan: "Manual check",
			ActionType:      triage.ActionManual,
			ProposedCommand: "# manual verification",
			ProviderName:    "claude",
			ConfidenceScore: 0.9,
		}, "coordinator")
		if err != nil {
			t.Fatalf("CreateProposalForActor(%s): %v", id, err)
		}
		return p
	}

	pApprove := makeProp("approve")
	pIgnore := makeProp("ignore")

	srv := NewServer(0, nil, nil, engine, nil, ServerOptions{
		APIToken:        "async-token",
		RequireAPIToken: true,
	})
	h := testHandler(t, srv)

	approveStart := time.Now()
	approveRR := serveJSONAuthRequest(h, http.MethodPost, "/api/proposals/"+pApprove.ID+"/approve", `{}`, "async-token")
	if approveRR.Code != http.StatusOK {
		t.Fatalf("approve status = %d, body = %s", approveRR.Code, approveRR.Body.String())
	}
	if elapsed := time.Since(approveStart); elapsed > 200*time.Millisecond {
		t.Fatalf("POST /approve blocked for %v while executor was blocked", elapsed)
	}
	select {
	case <-exec.started:
	case <-time.After(time.Second):
		t.Fatal("expected background executor to start asynchronously after Approve returned")
	}

	ignoreStart := time.Now()
	ignoreRR := serveJSONAuthRequest(h, http.MethodPost, "/api/proposals/"+pIgnore.ID+"/ignore", `{"reason":"noise"}`, "async-token")
	if ignoreRR.Code != http.StatusOK {
		t.Fatalf("ignore status = %d, body = %s", ignoreRR.Code, ignoreRR.Body.String())
	}
	if elapsed := time.Since(ignoreStart); elapsed > 200*time.Millisecond {
		t.Fatalf("POST /ignore blocked for %v", elapsed)
	}
}
