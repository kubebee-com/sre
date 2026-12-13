package agentharness

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestParseHarnessKindDefaultsToCodex(t *testing.T) {
	got, err := ParseHarnessKind("")
	if err != nil {
		t.Fatalf("ParseHarnessKind(\"\") error = %v", err)
	}
	if got != HarnessCodex {
		t.Fatalf("default harness = %q, want %q", got, HarnessCodex)
	}

	got, err = ParseHarnessKind("AGY")
	if err != nil {
		t.Fatalf("ParseHarnessKind(\"AGY\") error = %v", err)
	}
	if got != HarnessAgy {
		t.Fatalf("agy harness = %q, want %q", got, HarnessAgy)
	}

	if _, err := ParseHarnessKind("unknown-cli"); err == nil {
		t.Fatal("expected error for unsupported harness")
	}
}

func TestBuildCommandSpecCodexAndAgy(t *testing.T) {
	cfg := Config{
		Enabled:         true,
		SandboxMode:     SandboxModeLocal,
		Model:           "gpt-test-model",
		ReasoningEffort: "high",
	}

	codexPlan, err := BuildCommandSpec(cfg, HarnessCodex, PhasePlan, "diagnose")
	if err != nil {
		t.Fatalf("codex plan error = %v", err)
	}
	if codexPlan.Binary != "codex" {
		t.Fatalf("codex binary = %q, want codex", codexPlan.Binary)
	}
	joined := strings.Join(codexPlan.Args, " ")
	for _, want := range []string{"exec", "--skip-git-repo-check", `approval_policy="never"`, "--sandbox read-only", "--model gpt-test-model", `model_reasoning_effort="high"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("codex plan args %q missing %q", joined, want)
		}
	}

	codexApply, err := BuildCommandSpec(cfg, HarnessCodex, PhaseApply, "apply")
	if err != nil {
		t.Fatalf("codex apply error = %v", err)
	}
	if !strings.Contains(strings.Join(codexApply.Args, " "), "--sandbox workspace-write") {
		t.Errorf("codex apply args %q missing workspace-write sandbox", strings.Join(codexApply.Args, " "))
	}

	k8sCfg := Config{
		Enabled:         true,
		SandboxMode:     SandboxModeK8sJob,
		Model:           "gpt-test-model",
		ReasoningEffort: "high",
	}
	codexK8s, err := BuildCommandSpec(k8sCfg, HarnessCodex, PhasePlan, "diagnose")
	if err != nil {
		t.Fatalf("codex k8s-job error = %v", err)
	}
	if !strings.Contains(strings.Join(codexK8s.Args, " "), `approval_policy="never"`) {
		t.Errorf("codex k8s-job args %q missing approval_policy=\"never\"", strings.Join(codexK8s.Args, " "))
	}
	if !strings.Contains(strings.Join(codexK8s.Args, " "), "--sandbox danger-full-access") {
		t.Errorf("codex k8s-job args %q missing danger-full-access", strings.Join(codexK8s.Args, " "))
	}

	agyPlan, err := BuildCommandSpec(cfg, HarnessAgy, PhasePlan, "diagnose")
	if err != nil {
		t.Fatalf("agy plan error = %v", err)
	}
	if agyPlan.Binary != "agy" {
		t.Fatalf("agy binary = %q, want agy", agyPlan.Binary)
	}
	agyJoined := strings.Join(agyPlan.Args, " ")
	for _, want := range []string{"--print", "--mode plan", "--sandbox", "--output-format json", "--json-schema", "--model gpt-test-model", "--effort high"} {
		if !strings.Contains(agyJoined, want) {
			t.Errorf("agy plan args %q missing %q", agyJoined, want)
		}
	}

	agyApply, err := BuildCommandSpec(cfg, HarnessAgy, PhaseApply, "apply")
	if err != nil {
		t.Fatalf("agy apply error = %v", err)
	}
	if !strings.Contains(strings.Join(agyApply.Args, " "), "--mode accept-edits") {
		t.Errorf("agy apply args %q missing accept-edits mode", strings.Join(agyApply.Args, " "))
	}
}

func TestBuildJobSpecSecurityAndRuntimeClass(t *testing.T) {
	cfg := Config{
		Enabled:          true,
		RuntimeClassName: "gvisor",
		Namespace:        "sre",
		GitOpsSecretName: "sre-gitops-token",
	}
	runner := NewK8sJobRunner(fake.NewSimpleClientset(), cfg)

	planJob, err := runner.BuildJobSpec("sre-solver-plan-codex-1234", "prompt-cm", HarnessCodex, PhasePlan, map[string]string{"sre.kubebee.com/issue-id": "issue-1"})
	if err != nil {
		t.Fatalf("BuildJobSpec(plan) error = %v", err)
	}
	spec := planJob.Spec.Template.Spec
	if spec.RuntimeClassName == nil || *spec.RuntimeClassName != "gvisor" {
		t.Fatalf("RuntimeClassName = %v, want gvisor", spec.RuntimeClassName)
	}
	if spec.ServiceAccountName != DefaultPlanServiceAccount {
		t.Fatalf("plan ServiceAccountName = %q, want %q", spec.ServiceAccountName, DefaultPlanServiceAccount)
	}
	if spec.SecurityContext == nil || spec.SecurityContext.RunAsNonRoot == nil || !*spec.SecurityContext.RunAsNonRoot {
		t.Fatal("expected pod RunAsNonRoot=true")
	}
	c := spec.Containers[0]
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Fatal("expected AutomountServiceAccountToken=false when guardrail proxy is enabled")
	}
	if spec.EnableServiceLinks == nil || *spec.EnableServiceLinks {
		t.Fatal("expected EnableServiceLinks=false when guardrail proxy is enabled")
	}
	if c.SecurityContext == nil || c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("expected container ReadOnlyRootFilesystem=true")
	}
	if c.SecurityContext.AllowPrivilegeEscalation == nil || *c.SecurityContext.AllowPrivilegeEscalation {
		t.Fatal("expected AllowPrivilegeEscalation=false")
	}
	for _, env := range c.Env {
		if env.Name == "SRE_KUBE_PROXY_URL" && env.Value != "https://127.0.0.1:18080" {
			t.Fatalf("SRE_KUBE_PROXY_URL = %q, want https://127.0.0.1:18080", env.Value)
		}
		if env.Name == "GITOPS_TOKEN" {
			t.Fatal("untrusted agent container must NEVER mount GITOPS_TOKEN")
		}
		if env.Name == "OPENAI_API_KEY" && env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
			t.Fatal("untrusted agent container must NOT mount real OPENAI_API_KEY secret when proxy is enabled")
		}
	}
	if len(spec.InitContainers) == 0 || spec.InitContainers[0].Name != "guardrail-proxy" {
		t.Fatalf("expected guardrail-proxy native sidecar in InitContainers, got %+v", spec.InitContainers)
	}
	proxyContainer := spec.InitContainers[0]
	if proxyContainer.RestartPolicy == nil || *proxyContainer.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatal("expected guardrail-proxy to have RestartPolicy=Always native sidecar")
	}
	if proxyContainer.StartupProbe == nil || proxyContainer.StartupProbe.Exec == nil || proxyContainer.StartupProbe.HTTPGet != nil {
		t.Fatalf("expected guardrail-proxy StartupProbe to use Exec (pod loopback), got %+v", proxyContainer.StartupProbe)
	}
	wantProbeCmd := []string{"/usr/local/bin/sre-agent", "guardrail-proxy", "--healthcheck"}
	if strings.Join(proxyContainer.StartupProbe.Exec.Command, " ") != strings.Join(wantProbeCmd, " ") {
		t.Fatalf("guardrail-proxy StartupProbe.Exec.Command = %v, want %v", proxyContainer.StartupProbe.Exec.Command, wantProbeCmd)
	}
	for _, env := range proxyContainer.Env {
		if env.Name == "GITOPS_TOKEN" {
			t.Fatal("plan phase guardrail-proxy must NOT mount GITOPS_TOKEN")
		}
	}

	applyJob, err := runner.BuildJobSpec("sre-solver-apply-agy-5678", "prompt-cm", HarnessAgy, PhaseApply, map[string]string{"sre.kubebee.com/proposal-id": "prop-1"})
	if err != nil {
		t.Fatalf("BuildJobSpec(apply) error = %v", err)
	}
	if applyJob.Spec.Template.Spec.ServiceAccountName != DefaultApplyServiceAccount {
		t.Fatalf("apply ServiceAccountName = %q, want %q", applyJob.Spec.Template.Spec.ServiceAccountName, DefaultApplyServiceAccount)
	}
	for _, env := range applyJob.Spec.Template.Spec.Containers[0].Env {
		if env.Name == "GITOPS_TOKEN" {
			t.Fatal("apply phase agent container must NOT receive GITOPS_TOKEN directly")
		}
	}
	foundGitOps := false
	for _, env := range applyJob.Spec.Template.Spec.InitContainers[0].Env {
		if env.Name == "GITOPS_TOKEN" {
			foundGitOps = true
		}
	}
	if !foundGitOps {
		t.Fatal("apply phase guardrail-proxy sidecar should mount configured GITOPS_TOKEN secret")
	}
}

func TestParseSolutionOutputRedactsSecretsAndUnwrapsEnvelope(t *testing.T) {
	inner := map[string]any{
		"summary":           "Align Tempo distributor containerPort 9095",
		"root_cause":        "Chart omits containerPort 9095; token=super-secret-value-123",
		"remediation_plan":  "Patch Deployment to declare port 9095",
		"action_type":       "AgentRemediation",
		"proposed_commands": []string{"kubectl -n tracing get svc tracing-distributor"},
		"gitops_patch":      "apps/tracing/fluxcd.yaml: +containerPort: 9095",
		"verification_plan": "Verify endpoints and rerun scanner",
		"rollback_plan":     "git revert HEAD",
		"confidence_score":  0.92,
	}
	innerJSON, _ := json.Marshal(inner)
	wrapped, _ := json.Marshal(map[string]any{"result": string(innerJSON)})

	sol, err := ParseSolutionOutput(string(wrapped), HarnessAgy, "gvisor", "super-secret-value-123")
	if err != nil {
		t.Fatalf("ParseSolutionOutput error = %v", err)
	}
	if strings.Contains(sol.RootCause, "super-secret-value-123") {
		t.Fatalf("secret leaked in root_cause: %q", sol.RootCause)
	}
	if sol.ActionType != triage.ActionAgentRemediation {
		t.Fatalf("ActionType = %q, want AgentRemediation", sol.ActionType)
	}
	if sol.Harness != HarnessAgy || sol.SandboxRuntime != "gvisor" {
		t.Fatalf("unexpected metadata: harness=%q runtime=%q", sol.Harness, sol.SandboxRuntime)
	}
}

func TestK8sJobRunnerCreateAndApplyLifecycle(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		job := action.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
		job.Status.Succeeded = 1
		// Seed a matching pod directly in the object tracker to avoid re-entering client.Fake mutex.
		_ = client.Tracker().Add(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      job.Name + "-pod",
				Namespace: job.Namespace,
				Labels:    map[string]string{"job-name": job.Name},
			},
		})
		return false, nil, nil
	})

	runner := NewK8sJobRunner(client, Config{
		Enabled:          true,
		Namespace:        "sre",
		RuntimeClassName: "gvisor",
		Timeout:          30 * time.Second,
	})
	runner.pollInterval = 5 * time.Millisecond
	runner.logFetcher = func(ctx context.Context, namespace, podName, container string) (string, error) {
		if strings.Contains(podName, "-plan-") {
			return `{"summary":"Fix port mismatch","root_cause":"Missing containerPort 9095","remediation_plan":"Add port 9095 to Deployment","action_type":"AgentRemediation","proposed_commands":["kubectl -n tracing patch deploy tracing-distributor"],"verification_plan":"Check endpoints","rollback_plan":"Revert patch","confidence_score":0.95}`, nil
		}
		return "Applied patch and verified tracing-distributor endpoints are healthy.", nil
	}

	issue := &scanner.Issue{
		ID:        "issue-tempo-9095",
		Namespace: "tracing",
		Kind:      "Service",
		Name:      "tracing-distributor",
		Category:  scanner.CategoryServicePortMismatch,
		Severity:  scanner.SeverityHigh,
		Summary:   "Service tracing-distributor target port 9095 is not declared",
	}

	sol, err := runner.CreateSolution(context.Background(), issue, "")
	if err != nil {
		t.Fatalf("CreateSolution() error = %v", err)
	}
	if sol.Harness != HarnessCodex {
		t.Fatalf("default CreateSolution harness = %q, want codex", sol.Harness)
	}
	if sol.JobName == "" || !strings.HasPrefix(sol.JobName, "sre-solver-plan-codex-") {
		t.Fatalf("unexpected JobName = %q", sol.JobName)
	}
	diag := sol.ToDiagnosis(issue)
	if diag.ActionType != triage.ActionAgentRemediation || diag.AgentHarness != "codex" || diag.SandboxRuntime != "gvisor" {
		t.Fatalf("unexpected Diagnosis = %+v", diag)
	}

	out, err := runner.ApplySolution(context.Background(), ApplyRequest{
		ProposalID:       "prop-123",
		IssueID:          issue.ID,
		Namespace:        issue.Namespace,
		Kind:             issue.Kind,
		Name:             issue.Name,
		ApprovedBy:       "kevin",
		Harness:          HarnessCodex,
		Summary:          sol.Summary,
		RootCause:        sol.RootCause,
		RemediationPlan:  sol.RemediationPlan,
		ProposedCommands: sol.ProposedCommands,
		VerificationPlan: sol.VerificationPlan,
		RollbackPlan:     sol.RollbackPlan,
	})
	if err != nil {
		t.Fatalf("ApplySolution() error = %v", err)
	}
	if !strings.Contains(out, "verified tracing-distributor endpoints") {
		t.Fatalf("unexpected ApplySolution output: %q", out)
	}
}

func TestParseSolutionOutputHandlesInterleavedStderrAndMarkedSolution(t *testing.T) {
	// Simulate prompt schema + valid codex message + interleaved stderr `tokens used` corrupting duplicate stdout copy.
	rawInterleaved := `Return ONLY a single valid JSON object matching this schema:
{"type":"object","required":["summary","root_cause","remediation_plan"]}
codex
{"summary":"Retain operator ClusterRoleBinding","root_cause":"Flux owns cluster-reconciler","remediation_plan":"Keep binding scoped to flux-system SA","action_type":"Manual","proposed_commands":["kubectl get clusterrolebinding cluster-reconciler"],"verification_plan":"Confirm subjects","rollback_plan":"No changes","confidence_score":0.85}
tokens used
{
  "summary": "Retain operator ClusterRoleBinding",
  "proposed_commands": [
    "kubectl get clusterrolebinding cluster-reconciler",
149,934
    "kubectl get deploy -n flux-system"
  ],
  "remediation_plan": "Keep binding scoped"
}`
	sol, err := ParseSolutionOutput(rawInterleaved, HarnessCodex, "gvisor")
	if err != nil {
		t.Fatalf("ParseSolutionOutput failed on interleaved output with earlier valid solution: %v", err)
	}
	if sol.Summary != "Retain operator ClusterRoleBinding" {
		t.Fatalf("unexpected summary: %q", sol.Summary)
	}

	// Marked solution block takes precedence cleanly even when noisy JSON appears earlier.
	rawMarked := `{"summary":"","remediation_plan":""}
noisy corrupted output
===SRE_SOLUTION_BEGIN===
{"summary":"Clean marked solution","root_cause":"Verified root cause","remediation_plan":"Apply clean patch","action_type":"GitOpsPR","proposed_commands":[],"verification_plan":"Check ready","rollback_plan":"Revert","confidence_score":0.91}
===SRE_SOLUTION_END===`
	markedSol, err := ParseSolutionOutput(rawMarked, HarnessCodex, "gvisor")
	if err != nil {
		t.Fatalf("ParseSolutionOutput failed on marked output: %v", err)
	}
	if markedSol.Summary != "Clean marked solution" || markedSol.ActionType != triage.ActionGitOpsPR {
		t.Fatalf("unexpected marked solution: %+v", markedSol)
	}

	// BuildContainerCommand uses -o /tmp/sre-solution.txt for Codex Plan phase.
	cmd, err := BuildContainerCommand(Config{Enabled: true, SandboxMode: SandboxModeK8sJob}, HarnessCodex, PhasePlan, "/etc/sre-solver/prompt.txt")
	if err != nil {
		t.Fatalf("BuildContainerCommand error = %v", err)
	}
	if len(cmd) != 3 || !strings.Contains(cmd[2], "/tmp/sre-solution.txt") || !strings.Contains(cmd[2], "===SRE_SOLUTION_BEGIN===") {
		t.Fatalf("unexpected BuildContainerCommand script: %v", cmd)
	}
}

func TestK8sJobRunnerCreateAndOpenPRFallsBackToExistingPR(t *testing.T) {
	newRunner := func(t *testing.T, logOut string, check func(context.Context, string, string, string) (*PRLookupResult, error)) *K8sJobRunner {
		t.Helper()
		client := fake.NewSimpleClientset()
		client.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
			job := action.(k8stesting.CreateAction).GetObject().(*batchv1.Job)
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
		runner := NewK8sJobRunner(client, Config{
			Enabled:          true,
			Namespace:        "sre",
			RuntimeClassName: "gvisor",
			Timeout:          30 * time.Second,
			Repos: []GitRepoConfig{
				{Key: "myk3s", URL: "https://github.com/org/myk3s.git", BaseBranch: "main", BranchPrefix: "sre-fix/", Default: true},
			},
		})
		runner.pollInterval = 5 * time.Millisecond
		runner.logFetcher = func(ctx context.Context, namespace, podName, container string) (string, error) {
			return logOut, nil
		}
		runner.prChecker = check
		return runner
	}

	baseReq := PRRequest{
		Issue: &scanner.Issue{
			ID:        "issue-1",
			Namespace: "monitoring",
			Kind:      "Deployment",
			Name:      "grafana",
			Category:  scanner.CategoryPodLogError,
			Severity:  scanner.SeverityMedium,
			Summary:   "Test fallback",
		},
		TargetRepo: "myk3s",
		Branch:     "sre-fix/test-branch",
		Draft:      true,
	}

	t.Run("recovers open PR on target branch when stdout only had cross-repo URL", func(t *testing.T) {
		runner := newRunner(
			t,
			"Mentioned upstream ref https://github.com/grafana/grafana/pull/120283 but omitted target URL.",
			func(ctx context.Context, repoKey, branch, branchStem string) (*PRLookupResult, error) {
				if repoKey != "myk3s" || branch != "sre-fix/test-branch" {
					t.Fatalf("unexpected prChecker args: repoKey=%q branch=%q", repoKey, branch)
				}
				return &PRLookupResult{
					Found:    true,
					State:    "open",
					PRURL:    "https://github.com/org/myk3s/pull/77",
					PRNumber: 77,
					Branch:   branch,
					Draft:    true,
				}, nil
			},
		)
		res, err := runner.CreateAndOpenPR(context.Background(), baseReq)
		if err != nil {
			t.Fatalf("CreateAndOpenPR() error = %v", err)
		}
		if res.PRURL != "https://github.com/org/myk3s/pull/77" || res.PRNumber != 77 || res.Reused || res.JobName == "" {
			t.Fatalf("unexpected CreateAndOpenPR fallback result: %+v", res)
		}
	})

	t.Run("recovers closed-unmerged PR as SkippedClosed", func(t *testing.T) {
		runner := newRunner(
			t,
			"No PR URL emitted.",
			func(ctx context.Context, repoKey, branch, branchStem string) (*PRLookupResult, error) {
				return &PRLookupResult{
					Found:    true,
					State:    "closed",
					Merged:   false,
					PRURL:    "https://github.com/org/myk3s/pull/76",
					PRNumber: 76,
					Branch:   branch,
				}, nil
			},
		)
		res, err := runner.CreateAndOpenPR(context.Background(), baseReq)
		if err != nil {
			t.Fatalf("CreateAndOpenPR() error = %v", err)
		}
		if !res.SkippedClosed || res.PRNumber != 76 {
			t.Fatalf("expected SkippedClosed PR #76, got %+v", res)
		}
	})

	t.Run("returns parse error when fallback finds nothing or merged PR", func(t *testing.T) {
		for label, lookup := range map[string]*PRLookupResult{
			"not_found": {Found: false},
			"merged":    {Found: true, State: "closed", Merged: true, PRURL: "https://github.com/org/myk3s/pull/75", PRNumber: 75},
		} {
			t.Run(label, func(t *testing.T) {
				runner := newRunner(
					t,
					"Referenced https://github.com/grafana/grafana/pull/120283 only.",
					func(ctx context.Context, repoKey, branch, branchStem string) (*PRLookupResult, error) {
						return lookup, nil
					},
				)
				if _, err := runner.CreateAndOpenPR(context.Background(), baseReq); err == nil {
					t.Fatalf("expected parse error for fallback case %s", label)
				}
			})
		}
	})
}

func TestSolutionToDiagnosisNormalizesManualAndGitOpsPRCommands(t *testing.T) {
	issue := &scanner.Issue{
		ID:       "iss-vault-sealed-1",
		Severity: scanner.SeverityCritical,
	}

	validCases := []struct {
		name       string
		actionType triage.ActionType
		proposed   []string
		wantPrefix string
	}{
		{
			name:       "manual vault cli instruction",
			actionType: triage.ActionManual,
			proposed:   []string{"vault status"},
			wantPrefix: "# vault status",
		},
		{
			name:       "manual prose guidance",
			actionType: triage.ActionManual,
			proposed:   []string{"From an authorized operator workstation, unseal Vault"},
			wantPrefix: "# From an authorized operator workstation, unseal Vault",
		},
		{
			name:       "gitops-pr helm instruction",
			actionType: triage.ActionGitOpsPR,
			proposed:   []string{"helm template ./apps/quantvibe"},
			wantPrefix: "# helm template ./apps/quantvibe",
		},
		{
			name:       "manual allowlisted kubectl preserved",
			actionType: triage.ActionManual,
			proposed:   []string{"kubectl get pods -n vault"},
			wantPrefix: "kubectl get pods -n vault",
		},
		{
			name:       "manual kubectl jsonpath comment-normalized",
			actionType: triage.ActionManual,
			proposed:   []string{"kubectl get node worker-1 -o jsonpath='{.status.nodeInfo.architecture}'"},
			wantPrefix: "# kubectl get node worker-1 -o jsonpath='{.status.nodeInfo.architecture}'",
		},
	}

	for _, tc := range validCases {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			sol := &Solution{
				Harness:          HarnessCodex,
				SandboxRuntime:   "gvisor",
				Summary:          "Vault pod is sealed",
				RootCause:        "Vault restarted and requires operator unseal",
				RemediationPlan:  "Run vault-unseal workflow from control host",
				ActionType:       tc.actionType,
				ProposedCommands: tc.proposed,
				ConfidenceScore:  0.92,
			}
			diag := sol.ToDiagnosis(issue)
			if diag == nil {
				t.Fatal("ToDiagnosis returned nil")
			}
			if diag.ProposedCommand != tc.wantPrefix {
				t.Fatalf("ProposedCommand = %q, want %q", diag.ProposedCommand, tc.wantPrefix)
			}
			if err := triage.ValidateDiagnosis(diag, issue.ID); err != nil {
				t.Fatalf("ValidateDiagnosis() unexpected error = %v", err)
			}
		})
	}

	rejectedCases := []struct {
		name     string
		proposed []string
	}{
		{
			name:     "credential in non-allowlisted command",
			proposed: []string{"vault status --token=secret-value-123"},
		},
		{
			name:     "unsafe kubectl with embedded token rejected",
			proposed: []string{"kubectl --token=secret-value-123 get pods"},
		},
		{
			name:     "multiline shell injection rejected",
			proposed: []string{"vault status\nrm -rf /"},
		},
		{
			name:     "control char rejected",
			proposed: []string{"vault status\x00hidden"},
		},
	}

	for _, tc := range rejectedCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			sol := &Solution{
				Harness:          HarnessCodex,
				SandboxRuntime:   "gvisor",
				Summary:          "Unsafe command test",
				RootCause:        "Fixture root cause",
				RemediationPlan:  "Fixture remediation plan",
				ActionType:       triage.ActionManual,
				ProposedCommands: tc.proposed,
				ConfidenceScore:  0.85,
			}
			diag := sol.ToDiagnosis(issue)
			if err := triage.ValidateDiagnosis(diag, issue.ID); err == nil {
				t.Fatalf("ValidateDiagnosis() unexpectedly accepted %q", diag.ProposedCommand)
			}
		})
	}
}

func TestPRPromptAndGitOpsFetchCleanFailedCloneDirs(t *testing.T) {
	defaultRepo := GitRepoConfig{
		Key:        "myk3s",
		URL:        "https://github.com/org/myk3s.git",
		BaseBranch: "main",
		Default:    true,
	}
	secondaryRepo := GitRepoConfig{
		Key:        "quantvibe",
		URL:        "https://github.com/quant-vibe/quantvibe.git",
		BaseBranch: "main",
	}

	secondaryPrompt := BuildPRPrompt(PRRequest{Branch: "sre-fix/test-branch"}, secondaryRepo, nil)
	if strings.Contains(secondaryPrompt, "fall back to /workspace/gitops") {
		t.Fatalf("secondary repo PR prompt must not instruct falling back to /workspace/gitops:\n%s", secondaryPrompt)
	}
	if !strings.Contains(secondaryPrompt, "/workspace/repos/quantvibe") || !strings.Contains(secondaryPrompt, "--repo quantvibe") {
		t.Fatalf("secondary repo PR prompt missing expected repo path or flag:\n%s", secondaryPrompt)
	}

	defaultPrompt := BuildPRPrompt(PRRequest{Branch: "sre-fix/test-branch"}, defaultRepo, nil)
	if !strings.Contains(defaultPrompt, "1. cd /workspace/gitops.") {
		t.Fatalf("default repo PR prompt missing direct /workspace/gitops step:\n%s", defaultPrompt)
	}

	runner := NewK8sJobRunner(fake.NewSimpleClientset(), Config{
		Enabled:          true,
		Namespace:        "sre",
		RuntimeClassName: "gvisor",
		Repos:            []GitRepoConfig{defaultRepo, secondaryRepo},
	})
	jobSpec, err := runner.BuildJobSpec("sre-solver-pr-codex-test", "prompt-cm", HarnessCodex, PhasePR, nil)
	if err != nil {
		t.Fatalf("BuildJobSpec(PhasePR) error = %v", err)
	}
	var fetchCmd string
	for _, ic := range jobSpec.Spec.Template.Spec.InitContainers {
		if ic.Name == "gitops-fetch" {
			fetchCmd = strings.Join(ic.Command, " ")
		}
	}
	if !strings.Contains(fetchCmd, "rm -rf /workspace/repos/quantvibe") {
		t.Fatalf("gitops-fetch must remove empty /workspace/repos/<key> on failed clone, got:\n%s", fetchCmd)
	}
}
