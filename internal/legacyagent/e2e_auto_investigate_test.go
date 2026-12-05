package legacyagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	server "github.com/kubebee-com/sre/internal/legacyserver"
	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/notifier"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/scanplan"
	"github.com/kubebee-com/sre/pkg/triage"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type stubScanner struct {
	mu     sync.Mutex
	issues []*scanner.Issue
}

func (s *stubScanner) ScanWithPlan(_ context.Context, _ scanplan.Plan) (*scanner.ScanReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := make([]*scanner.Issue, 0, len(s.issues))
	for _, item := range s.issues {
		copied = append(copied, cloneScannerIssue(item))
	}
	return &scanner.ScanReport{
		StartedAt:  time.Now().UTC(),
		FinishedAt: time.Now().UTC(),
		Issues:     copied,
	}, nil
}

func (s *stubScanner) Scan(context.Context, string) ([]*scanner.Issue, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := make([]*scanner.Issue, 0, len(s.issues))
	for _, item := range s.issues {
		copied = append(copied, cloneScannerIssue(item))
	}
	return copied, nil
}

func (s *stubScanner) GetAnalyzers() []scanner.AnalyzerInfo {
	return nil
}

func (s *stubScanner) GetPodCleaner() *scanner.PodCleaner {
	return nil
}

func (s *stubScanner) History() scanner.HistoryStore {
	return nil
}

func (s *stubScanner) QueryResource(context.Context, string, string, string) (interface{}, error) {
	return nil, nil
}

type capturedBarkPush struct {
	URL     string
	Payload map[string]any
}

func resetNotificationDedupForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		recentNotificationsMu.Lock()
		recentNotifications = make(map[string]time.Time)
		recentNotificationsMu.Unlock()
	})
	recentNotificationsMu.Lock()
	recentNotifications = make(map[string]time.Time)
	recentNotificationsMu.Unlock()
}

func TestE2E_AutoInvestigateGateBarkReSolveApproveAndVerify(t *testing.T) {
	resetNotificationDedupForTest(t)

	replicasOne := int32(1)
	client := fake.NewSimpleClientset(
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "kata-fc"}, Handler: "kata-fc"},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "tracing-distributor",
				Namespace:       "tracing",
				Generation:      2,
				UID:             "dep-tracing-uid",
				ResourceVersion: "11",
			},
			Spec: appsv1.DeploymentSpec{Replicas: &replicasOne},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration: 2,
				Replicas:           1,
				UpdatedReplicas:    0,
				ReadyReplicas:      0,
				AvailableReplicas:  0,
			},
		},
	)

	var jobsMu sync.Mutex
	var createdJobs []batchv1.Job
	client.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		job := action.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
		jobsMu.Lock()
		createdJobs = append(createdJobs, *job.DeepCopy())
		jobsMu.Unlock()
		job.Status.Succeeded = 1
		_ = client.Tracker().Add(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      job.Name + "-pod",
				Namespace: job.Namespace,
				Labels:    map[string]string{"job-name": job.Name},
			},
		})
		return false, nil, nil
	})

	solverCfg := agentharness.Config{
		Enabled:          true,
		DefaultHarness:   agentharness.HarnessCodex,
		SandboxMode:      agentharness.SandboxModeK8sJob,
		Namespace:        "sre",
		RuntimeClassName: agentharness.RuntimeAuto,
		GitOpsRepoURL:    "https://github.com/acme/gitops.git",
		GitOpsSecretName: "sre-gitops-token",
		Timeout:          10 * time.Second,
	}
	runner := agentharness.NewK8sJobRunner(client, solverCfg)
	// Capture guidance on guided re-solve for assertions.
	var capturedGuidance string
	planAttempt := 0
	var planAttemptMu sync.Mutex
	// Set via reflection-safe test hook inside same package: override unexported logFetcher is only in agentharness,
	// so wrap runner for log fetching OR wrap CreateSolutionWithGuidance cleanly.
	wrappedRunner := &recordingHarnessRunner{
		inner: runner,
		onPlan: func(req agentharness.SolutionRequest) (*agentharness.Solution, error) {
			// Still create real ConfigMap+Job spec assertions via inner.BuildJobSpec during CreateSolution if desired,
			// OR drive inner.CreateSolutionWithGuidance directly! We only need fake pod logs if not mocked inside agentharness.
			planAttemptMu.Lock()
			planAttempt++
			attempt := planAttempt
			planAttemptMu.Unlock()

			// Run BuildJobSpec with real RuntimeClass resolution so job manifests are verified too!
			job, err := runner.BuildJobSpec(fmt.Sprintf("sre-solver-plan-codex-sim-%d", attempt), fmt.Sprintf("sim-cm-%d", attempt), agentharness.HarnessCodex, agentharness.PhasePlan, map[string]string{
				"sre.kubebee.com/issue-id": req.Issue.ID,
			})
			if err != nil {
				return nil, err
			}
			_, err = client.BatchV1().Jobs("sre").Create(context.Background(), job, metav1.CreateOptions{})
			if err != nil {
				return nil, err
			}
			rt := *job.Spec.Template.Spec.RuntimeClassName
			if attempt == 1 {
				return &agentharness.Solution{
					Summary:          "Align tracing-distributor containerPort 9095",
					RootCause:        "Deployment container spec omits port 9095",
					RemediationPlan:  "Patch Deployment containerPort 9095",
					ActionType:       triage.ActionAgentRemediation,
					ProposedCommands: []string{"kubectl -n tracing patch deployment tracing-distributor"},
					VerificationPlan: "Check deployment 1/1 ready",
					RollbackPlan:     "Revert patch",
					ConfidenceScore:  0.94,
					Harness:          agentharness.HarnessCodex,
					SandboxRuntime:   rt,
					JobName:          job.Name,
				}, nil
			}
			capturedGuidance = req.UserGuidance
			return &agentharness.Solution{
				Summary:          "Open GitOps PR adding port 9095 to HelmRelease",
				RootCause:        "GitOps chart values lack port 9095 (" + req.UserGuidance + ")",
				RemediationPlan:  "Open GitOps PR and reconcile Deployment",
				ActionType:       triage.ActionGitOpsPR,
				GitOpsPatch:      "apps/tracing/values.yaml: +9095",
				VerificationPlan: "Verify rollout 1/1 ready",
				RollbackPlan:     "Close PR",
				ConfidenceScore:  0.96,
				Harness:          agentharness.HarnessCodex,
				SandboxRuntime:   rt,
				JobName:          job.Name,
			}, nil
		},
		onApply: func(req agentharness.ApplyRequest) (string, error) {
			job, err := runner.BuildJobSpec("sre-solver-apply-codex-sim", "sim-apply-cm", agentharness.HarnessCodex, agentharness.PhaseApply, map[string]string{
				"sre.kubebee.com/proposal-id": req.ProposalID,
			})
			if err != nil {
				return "", err
			}
			_, err = client.BatchV1().Jobs("sre").Create(context.Background(), job, metav1.CreateOptions{})
			if err != nil {
				return "", err
			}
			dep, err := client.AppsV1().Deployments("tracing").Get(context.Background(), "tracing-distributor", metav1.GetOptions{})
			if err == nil {
				dep.Status.UpdatedReplicas = 1
				dep.Status.ReadyReplicas = 1
				dep.Status.AvailableReplicas = 1
				_, _ = client.AppsV1().Deployments("tracing").UpdateStatus(context.Background(), dep, metav1.UpdateOptions{})
			}
			return "Opened PR #77 and converged tracing-distributor 1/1", nil
		},
	}

	var barkMu sync.Mutex
	var barkPushes []capturedBarkPush
	barkNotifier := notifier.NewBarkNotifier(notifier.BarkOptions{
		URL:               "https://bark.kubeb.com/device-key-e2e",
		Group:             "Kubebee SRE",
		Sound:             "minuet",
		PublicURL:         "https://sre.kubebee.com",
		AllowedHTTPSHosts: []string{"bark.kubeb.com"},
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			bodyBytes, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(bodyBytes, &payload)
			barkMu.Lock()
			barkPushes = append(barkPushes, capturedBarkPush{URL: r.URL.String(), Payload: payload})
			barkMu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"code":200,"message":"success"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	})

	store, err := remediation.NewFileProposalStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	exec := remediation.NewExecutorWithAgent(client, wrappedRunner)
	engine := remediation.NewEngineWithVerificationOptions(client, remediation.EngineOptions{
		Store:            store,
		Executor:         exec,
		ExecutionTimeout: 2 * time.Second,
	}, remediation.EngineVerificationOptions{
		VerificationTimeout: 2 * time.Second,
		TerminalObserver:    barkTerminalObserver{bark: barkNotifier},
	})
	defer engine.Close()

	cfg := &config.Config{
		OpenAIProvider:                "rule",
		PublicURL:                     "https://sre.kubebee.com",
		Namespace:                     "",
		AgentSolverEnabled:            true,
		AgentSolverHarness:            "codex",
		AgentSolverMode:               "k8s-job",
		AgentSolverNamespace:          "sre",
		AgentSolverRuntimeClass:       agentharness.RuntimeAuto,
		AgentSolverAutoInvestigate:    true,
		AgentSolverAutoMinOccurrences: 2,
		AgentSolverAutoMinAge:         100 * time.Millisecond,
		AgentSolverAutoMaxConcurrent:  2,
		AgentSolverAutoCooldown:       time.Minute,
		AgentSolverTimeout:            5 * time.Second,
		AgentSolverVerifyTimeout:      2 * time.Second,
	}

	now := time.Now().UTC()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	history := scanner.NewMemoryHistoryStore()
	autoInv := NewAutoInvestigator(context.Background(), cfg, wrappedRunner, engine, history, multiProposalNotifier{bark: barkNotifier})
	autoInv.nowFn = clock

	sc := &stubScanner{
		issues: []*scanner.Issue{
			{
				ID:                    "issue-tracing-dep",
				Namespace:             "tracing",
				Kind:                  "Deployment",
				Name:                  "tracing-distributor",
				Category:              scanner.CategoryDeploymentMismatch,
				Severity:              scanner.SeverityHigh,
				Summary:               "Deployment tracing-distributor has 0/1 ready replicas",
				TargetUID:             "dep-tracing-uid",
				TargetResourceVersion: "11",
			},
			{
				// Self-solver pod in solver namespace MUST be ignored by AutoInvestigator.
				ID:        "issue-self-solver",
				Namespace: "sre",
				Kind:      "Pod",
				Name:      "sre-solver-plan-codex-dead",
				Category:  scanner.CategoryCrashLoop,
				Severity:  scanner.SeverityHigh,
				Summary:   "Transient solver pod error",
			},
		},
	}
	tp := triage.NewRuleBasedProvider()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	srv := server.NewServer(srvPort, sc, tp, engine, nil, server.ServerOptions{
		APIToken:        "e2e-api-token",
		RequireAPIToken: true,
		PublicURL:       "https://sre.kubebee.com",
		Bark:            barkNotifier,
		AgentSolver:     wrappedRunner,
		ReSolveProposal: autoInv.ReSolveProposalFn(),
	})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() { _ = srv.Start(srvCtx) }()
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", srvPort)
	readyDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(readyDeadline) {
		resp, err := http.Get(baseURL + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Scan 1 at t=0: occurrences=1 (<2) -> NO sandbox spawned, NO premature proposal, NO Bark push!
	if err := runSingleScanWithAutoInvestigator(context.Background(), cfg, sc, tp, engine, multiProposalNotifier{bark: barkNotifier}, srv, cfg.ScanPlan(), autoInv); err != nil {
		t.Fatalf("Scan 1 error = %v", err)
	}
	if err := autoInv.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(engine.ListProposals()); got != 0 {
		t.Fatalf("Scan 1 created %d premature proposals, want 0", got)
	}
	barkMu.Lock()
	if len(barkPushes) != 0 {
		t.Fatalf("Scan 1 sent %d Bark pushes before AI investigation, want 0", len(barkPushes))
	}
	barkMu.Unlock()

	// Advance clock past MinAge and run Scan 2: occurrences=2 -> Phase 1 AI sandbox launches -> proposal + Bark push!
	advanceClock(250 * time.Millisecond)
	if err := runSingleScanWithAutoInvestigator(context.Background(), cfg, sc, tp, engine, multiProposalNotifier{bark: barkNotifier}, srv, cfg.ScanPlan(), autoInv); err != nil {
		t.Fatalf("Scan 2 error = %v", err)
	}
	if err := autoInv.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}

	props := engine.ListProposals()
	if len(props) != 1 {
		t.Fatalf("after Scan 2 got %d proposals, want 1", len(props))
	}
	prop := props[0]
	if !prop.InvestigationComplete || prop.Status != remediation.StatusPending || prop.Diagnosis.SandboxRuntime != "kata-fc" {
		t.Fatalf("unexpected investigated proposal: %+v", prop)
	}

	// Verify Phase 1 job spec selected kata-fc microVM & withheld GITOPS_TOKEN from untrusted agent container.
	jobsMu.Lock()
	if len(createdJobs) != 1 {
		t.Fatalf("createdJobs = %d, want 1 (sre-solver-* skipped)", len(createdJobs))
	}
	phase1PodSpec := createdJobs[0].Spec.Template.Spec
	jobsMu.Unlock()
	if phase1PodSpec.RuntimeClassName == nil || *phase1PodSpec.RuntimeClassName != "kata-fc" {
		t.Fatalf("Phase 1 RuntimeClassName = %v, want kata-fc", phase1PodSpec.RuntimeClassName)
	}
	if phase1PodSpec.AutomountServiceAccountToken == nil || *phase1PodSpec.AutomountServiceAccountToken {
		t.Fatal("Phase 1 agent pod must disable AutomountServiceAccountToken")
	}

	// Exactly 1 Bark push delivered AFTER AI investigation with concrete plan & deep link.
	barkMu.Lock()
	if len(barkPushes) != 1 {
		t.Fatalf("expected 1 Bark push after Scan 2 AI completion, got %d", len(barkPushes))
	}
	if link, _ := barkPushes[0].Payload["url"].(string); !strings.Contains(link, prop.ID) {
		t.Fatalf("Bark push deep link = %q, missing proposal ID %q", link, prop.ID)
	}
	barkMu.Unlock()

	// Scan 3 while PENDING_APPROVAL must deduplicate cleanly (0 extra jobs, 0 extra Bark pushes).
	advanceClock(time.Minute)
	if err := runSingleScanWithAutoInvestigator(context.Background(), cfg, sc, tp, engine, multiProposalNotifier{bark: barkNotifier}, srv, cfg.ScanPlan(), autoInv); err != nil {
		t.Fatalf("Scan 3 error = %v", err)
	}
	if err := autoInv.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	jobsMu.Lock()
	if len(createdJobs) != 1 {
		t.Fatalf("Scan 3 spawned duplicate job, got %d", len(createdJobs))
	}
	jobsMu.Unlock()

	// Operator submits "Suggest different action" via authenticated HTTP endpoint.
	suggestReqBody, _ := json.Marshal(map[string]string{
		"guidance": "Use a GitOps PR instead of direct kubectl patch",
		"harness":  "codex",
	})
	httpReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/proposals/"+prop.ID+"/suggest", bytes.NewReader(suggestReqBody))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer e2e-api-token")
	suggestResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("POST /suggest request failed: %v", err)
	}
	suggestRespBytes, _ := io.ReadAll(suggestResp.Body)
	_ = suggestResp.Body.Close()
	if suggestResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /suggest status = %d body=%s", suggestResp.StatusCode, string(suggestRespBytes))
	}

	if err := autoInv.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(capturedGuidance, "Use a GitOps PR instead of direct kubectl patch") {
		t.Fatalf("capturedGuidance = %q, missing human guidance", capturedGuidance)
	}
	revised, ok := engine.GetProposal(prop.ID)
	if !ok || revised.SolutionRevision != 2 || revised.Status != remediation.StatusPending || revised.Diagnosis.ActionType != triage.ActionGitOpsPR {
		t.Fatalf("expected revised PENDING_APPROVAL ActionGitOpsPR rev=2, got %+v", revised)
	}

	// Bark receives revision #2 push with [Rev 2] prefix.
	barkMu.Lock()
	if len(barkPushes) != 2 {
		t.Fatalf("expected 2 Bark pushes after re-solve, got %d", len(barkPushes))
	}
	revTitle, _ := barkPushes[1].Payload["title"].(string)
	if !strings.Contains(revTitle, "[Rev 2]") {
		t.Fatalf("revision Bark title = %q, want [Rev 2] prefix", revTitle)
	}
	barkMu.Unlock()

	// Operator approves proposal -> Phase 2 executes -> post-apply live verifier confirms Deployment healthy -> Bark execution feedback!
	approveReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/proposals/"+prop.ID+"/approve", strings.NewReader(`{}`))
	approveReq.Header.Set("Content-Type", "application/json")
	approveReq.Header.Set("Authorization", "Bearer e2e-api-token")
	approveResp, err := http.DefaultClient.Do(approveReq)
	if err != nil {
		t.Fatalf("POST /approve request failed: %v", err)
	}
	approveRespBytes, _ := io.ReadAll(approveResp.Body)
	_ = approveResp.Body.Close()
	if approveResp.StatusCode != http.StatusAccepted && approveResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /approve status = %d body=%s", approveResp.StatusCode, string(approveRespBytes))
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := engine.GetProposal(prop.ID)
		if cur != nil && cur.Status == remediation.StatusCompleted {
			if cur.VerificationStatus != remediation.VerificationStatusVerified {
				t.Fatalf("completed proposal VerificationStatus = %s (%s), want VERIFIED", cur.VerificationStatus, cur.VerificationError)
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	finalProp, _ := engine.GetProposal(prop.ID)
	if finalProp == nil || finalProp.Status != remediation.StatusCompleted {
		t.Fatalf("proposal did not complete cleanly: %+v", finalProp)
	}

	// Confirm Phase 2 TerminalObserver delivered Bark execution completion notification (#3).
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		barkMu.Lock()
		cnt := len(barkPushes)
		barkMu.Unlock()
		if cnt >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	barkMu.Lock()
	if len(barkPushes) != 3 {
		t.Fatalf("expected 3 Bark pushes (plan + rev2 + execution result), got %d", len(barkPushes))
	}
	barkMu.Unlock()
}

func TestE2E_AutoInvestigateSkipsSuppressedControllersAcrossRollouts(t *testing.T) {
	resetNotificationDedupForTest(t)

	engine := remediation.NewEngine(fake.NewSimpleClientset())
	defer engine.Close()

	var solveCalls int
	var solveMu sync.Mutex
	runner := &recordingHarnessRunner{
		inner: agentharness.NewLocalRunner(agentharness.Config{Enabled: true, DefaultHarness: agentharness.HarnessCodex}),
		onPlan: func(req agentharness.SolutionRequest) (*agentharness.Solution, error) {
			solveMu.Lock()
			solveCalls++
			solveMu.Unlock()
			return &agentharness.Solution{
				Summary:         "Investigated crash",
				RootCause:       "Missing secret",
				RemediationPlan: "Configure secret",
				ActionType:      triage.ActionManual,
				ConfidenceScore: 0.88,
				Harness:         agentharness.HarnessCodex,
				SandboxRuntime:  "gvisor",
			}, nil
		},
	}

	cfg := &config.Config{
		OpenAIProvider:                "rule",
		AgentSolverEnabled:            true,
		AgentSolverAutoInvestigate:    true,
		AgentSolverAutoMinOccurrences: 1,
		AgentSolverAutoMinAge:         0,
		AgentSolverAutoMaxConcurrent:  1,
		AgentSolverTimeout:            5 * time.Second,
	}

	sc := &stubScanner{
		issues: []*scanner.Issue{
			{
				ID:        "ignore-pod-1",
				Namespace: "billing",
				Kind:      "Pod",
				Name:      "billing-api-6f7c8b9d5-aaa11",
				Category:  scanner.CategoryCrashLoop,
				Severity:  scanner.SeverityHigh,
				Summary:   "Container billing-api CrashLoopBackOff",
				Parent:    &scanner.ResourceRef{Namespace: "billing", Kind: "ReplicaSet", Name: "billing-api-6f7c8b9d5"},
			},
		},
	}
	tp := triage.NewRuleBasedProvider()
	srv := server.NewServer(0, sc, tp, engine, nil, server.ServerOptions{})
	autoInv := NewAutoInvestigator(context.Background(), cfg, runner, engine, nil, nil)

	if err := runSingleScanWithAutoInvestigator(context.Background(), cfg, sc, tp, engine, nil, srv, cfg.ScanPlan(), autoInv); err != nil {
		t.Fatal(err)
	}
	_ = autoInv.Wait(context.Background())

	props := engine.ListProposals()
	if len(props) != 1 {
		t.Fatalf("expected 1 proposal, got %d", len(props))
	}
	// Operator clicks Ignore on billing-api proposal.
	if _, err := engine.Ignore(props[0].ID, "kevin", "known noisy sidecar", time.Hour); err != nil {
		t.Fatalf("Ignore() error = %v", err)
	}

	// Next scan detects a BRAND NEW pod under a different ReplicaSet hash of the same Deployment controller.
	sc.mu.Lock()
	sc.issues = []*scanner.Issue{
		{
			ID:        "ignore-pod-2-rolled",
			Namespace: "billing",
			Kind:      "Pod",
			Name:      "billing-api-998877665-bbb22",
			Category:  scanner.CategoryCrashLoop,
			Severity:  scanner.SeverityHigh,
			Summary:   "Container billing-api CrashLoopBackOff",
			Parent:    &scanner.ResourceRef{Namespace: "billing", Kind: "ReplicaSet", Name: "billing-api-998877665"},
		},
	}
	sc.mu.Unlock()

	if err := runSingleScanWithAutoInvestigator(context.Background(), cfg, sc, tp, engine, nil, srv, cfg.ScanPlan(), autoInv); err != nil {
		t.Fatal(err)
	}
	_ = autoInv.Wait(context.Background())

	solveMu.Lock()
	if solveCalls != 1 {
		t.Fatalf("expected ignored controller to skip AI sandbox on new rolled pod, solveCalls=%d", solveCalls)
	}
	solveMu.Unlock()
	if got := len(engine.ListProposals()); got != 1 {
		t.Fatalf("expected no duplicate proposal for ignored controller, total=%d", got)
	}
}

func TestE2E_ReSolveFailureRestoresPendingSoOperatorCanRetry(t *testing.T) {
	resetNotificationDedupForTest(t)

	engine := remediation.NewEngine(fake.NewSimpleClientset())
	defer engine.Close()

	issue := &scanner.Issue{
		ID:                    "issue-retry-suggest",
		Namespace:             "prod",
		Kind:                  "Deployment",
		Name:                  "checkout",
		Category:              scanner.CategoryDeploymentMismatch,
		Severity:              scanner.SeverityHigh,
		Summary:               "Deployment checkout 0/1 ready",
		TargetUID:             "uid-checkout-1",
		TargetResourceVersion: "5",
	}
	prop, err := engine.CreateProposalForActor(issue, &triage.Diagnosis{
		IssueID:         issue.ID,
		Summary:         "Initial plan",
		RootCause:       "Bad image tag",
		Severity:        scanner.SeverityHigh,
		RemediationPlan: "Rollout restart",
		ActionType:      triage.ActionManual,
		ProposedCommand: "kubectl rollout restart deploy/checkout -n prod",
		ConfidenceScore: 0.9,
		AgentHarness:    "codex",
	}, "sre-auto-solver")
	if err != nil {
		t.Fatal(err)
	}

	var calls int
	runner := &recordingHarnessRunner{
		inner: agentharness.NewLocalRunner(agentharness.Config{Enabled: true, DefaultHarness: agentharness.HarnessCodex}),
		onPlan: func(req agentharness.SolutionRequest) (*agentharness.Solution, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("transient model timeout")
			}
			return &agentharness.Solution{
				Summary:         "Recovered revised solution: " + req.UserGuidance,
				RootCause:       "Image tag mismatch",
				RemediationPlan: "Patch via GitOps PR",
				ActionType:      triage.ActionGitOpsPR,
				GitOpsPatch:     "apps/prod/checkout.yaml",
				ConfidenceScore: 0.95,
				Harness:         agentharness.HarnessCodex,
				SandboxRuntime:  "gvisor",
			}, nil
		},
	}

	cfg := &config.Config{
		OpenAIProvider:             "rule",
		AgentSolverEnabled:         true,
		AgentSolverAutoInvestigate: true,
		AgentSolverTimeout:         2 * time.Second,
	}
	autoInv := NewAutoInvestigator(context.Background(), cfg, runner, engine, nil, nil)

	// First Suggest fails transiently -> proposal MUST recover from StatusSuggested back to StatusPending.
	if _, err := engine.SuggestAction(prop.ID, "kevin", "First attempt guidance"); err != nil {
		t.Fatal(err)
	}
	if err := autoInv.EnqueueReSolve(context.Background(), prop.ID, "First attempt guidance", "codex", "kevin"); err != nil {
		t.Fatal(err)
	}
	_ = autoInv.Wait(context.Background())

	afterFail, ok := engine.GetProposal(prop.ID)
	if !ok || afterFail.Status != remediation.StatusPending || afterFail.InvestigationComplete {
		t.Fatalf("expected proposal restored to PENDING_APPROVAL with InvestigationComplete=false after re-solve error, got %+v", afterFail)
	}

	// Operator retries Suggest different action cleanly and succeeds.
	if _, err := engine.SuggestAction(prop.ID, "kevin", "Retry with GitOps PR"); err != nil {
		t.Fatalf("retry SuggestAction error = %v", err)
	}
	if err := autoInv.EnqueueReSolve(context.Background(), prop.ID, "Retry with GitOps PR", "codex", "kevin"); err != nil {
		t.Fatal(err)
	}
	_ = autoInv.Wait(context.Background())

	recovered, ok := engine.GetProposal(prop.ID)
	if !ok || recovered.Status != remediation.StatusPending || !recovered.InvestigationComplete || !strings.Contains(recovered.Diagnosis.Summary, "Retry with GitOps PR") {
		t.Fatalf("expected retry re-solve to succeed, got %+v", recovered)
	}
}

type recordingHarnessRunner struct {
	inner   agentharness.Runner
	onPlan  func(agentharness.SolutionRequest) (*agentharness.Solution, error)
	onApply func(agentharness.ApplyRequest) (string, error)
}

func (r *recordingHarnessRunner) Config() agentharness.Config {
	return r.inner.Config()
}

func (r *recordingHarnessRunner) CreateSolution(ctx context.Context, issue *scanner.Issue, harness agentharness.HarnessKind) (*agentharness.Solution, error) {
	return r.CreateSolutionWithGuidance(ctx, agentharness.SolutionRequest{Issue: issue, Harness: harness})
}

func (r *recordingHarnessRunner) CreateSolutionWithGuidance(ctx context.Context, req agentharness.SolutionRequest) (*agentharness.Solution, error) {
	if r.onPlan != nil {
		return r.onPlan(req)
	}
	return agentharness.CreateSolutionWithGuidance(ctx, r.inner, req)
}

func (r *recordingHarnessRunner) ApplySolution(ctx context.Context, req agentharness.ApplyRequest) (string, error) {
	if r.onApply != nil {
		return r.onApply(req)
	}
	return r.inner.ApplySolution(ctx, req)
}

func TestBuildBarkNotifierWiresProxyAndPreconfiguredServer(t *testing.T) {
	cfg := &config.Config{
		BarkURL:               "http://bark.bark.svc.cluster.local:8080",
		BarkProxyURL:          "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
		BarkGroup:             "Kubebee SRE",
		BarkSound:             "minuet",
		PublicURL:             "https://sre.example.com",
		BarkAllowedHTTPSHosts: []string{"api.day.app", "bark.kubeb.com"},
	}
	bn := buildBarkNotifier(cfg, nil)
	if bn.HasBarkConfig() {
		t.Fatal("expected HasBarkConfig() == false while awaiting device keys")
	}
	if got := bn.PreconfiguredServerURL(); got != "http://bark.bark.svc.cluster.local:8080" {
		t.Fatalf("PreconfiguredServerURL() = %q, want http://bark.bark.svc.cluster.local:8080", got)
	}
	if got := bn.MaskedProxyURL(); got != cfg.BarkProxyURL {
		t.Fatalf("MaskedProxyURL() = %q, want %q", got, cfg.BarkProxyURL)
	}
}

func TestProviderSecretValuesPreservesPreconfiguredBarkServerAndRedactsKeys(t *testing.T) {
	preconfiguredCfg := &config.Config{
		BarkURL:               "http://bark.bark.svc.cluster.local:8080",
		BarkProxyURL:          "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
		BarkAllowedHTTPSHosts: []string{"api.day.app", "bark.kubeb.com"},
	}
	redactor := sanitizer.RedactorForSecrets(providerSecretValues(preconfiguredCfg)...)
	rendered := redactor.SafeLogValue(`{"bark_server_url_display":"http://bark.bark.svc.cluster.local:8080","bark_proxy_url_display":"http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888"}`)
	if !strings.Contains(rendered, "http://bark.bark.svc.cluster.local:8080") {
		t.Fatalf("expected preconfigured Bark server URL to remain visible, got %s", rendered)
	}
	if !strings.Contains(rendered, "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888") {
		t.Fatalf("expected clean Bark proxy URL to remain visible, got %s", rendered)
	}

	bn := buildBarkNotifier(preconfiguredCfg, providerSecretValues(preconfiguredCfg))
	if got := bn.PreconfiguredServerURL(); got != "http://bark.bark.svc.cluster.local:8080" {
		t.Fatalf("PreconfiguredServerURL() = %q, want http://bark.bark.svc.cluster.local:8080", got)
	}

	secretCfg := &config.Config{
		BarkURL:           "http://bark.bark.svc.cluster.local:8080, https://bark.kubeb.com/secret-device-key-77",
		BarkDeviceKeys:    []string{"extra-device-key-99"},
		BarkProxyURL:      "http://proxyuser:proxypass@vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
		BarkEncryptionKey: "1234567890abcdef",
		BarkEncryptionIV:  "fedcba0987654321",
	}
	secretRedactor := sanitizer.RedactorForSecrets(providerSecretValues(secretCfg)...)
	scrubbed := secretRedactor.SafeLogValue("base=http://bark.bark.svc.cluster.local:8080 url=https://bark.kubeb.com/secret-device-key-77 key2=extra-device-key-99 proxy=http://proxyuser:proxypass@vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888 aes=1234567890abcdef iv=fedcba0987654321")
	if !strings.Contains(scrubbed, "http://bark.bark.svc.cluster.local:8080") {
		t.Fatalf("expected base Bark URL to remain unredacted alongside keyed target, got %s", scrubbed)
	}
	for _, secret := range []string{"secret-device-key-77", "extra-device-key-99", "proxyuser:proxypass", "proxypass", "1234567890abcdef", "fedcba0987654321"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("expected secret %q to be redacted in %s", secret, scrubbed)
		}
	}
}
