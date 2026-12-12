package agentharness

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

// HarnessKind identifies which AI coding agent CLI executes inside the sandbox.
type HarnessKind string

const (
	// HarnessCodex uses OpenAI Codex CLI (default).
	HarnessCodex HarnessKind = "codex"
	// HarnessAgy uses the `agy` CLI harness.
	HarnessAgy HarnessKind = "agy"
)

// SandboxMode controls how the agent harness process is isolated and launched.
type SandboxMode string

const (
	// SandboxModeK8sJob runs each agent invocation inside an ephemeral hardened
	// Kubernetes Job (with gVisor/Kata RuntimeClass by default).
	SandboxModeK8sJob SandboxMode = "k8s-job"
	// SandboxModeLocal executes the harness binary locally (for dev/CLI use).
	SandboxModeLocal SandboxMode = "local"
	// SandboxModeDisabled disables agent solution generation and execution.
	SandboxModeDisabled SandboxMode = "disabled"
)

// Phase separates read-only investigation/planning from approval-gated execution.
type Phase string

const (
	PhasePlan  Phase = "plan"
	PhasePR    Phase = "pr"
	PhaseApply Phase = "apply"
)

const (
	// RuntimeAuto probes cluster RuntimeClasses and prefers microVM (Kata/Firecracker)
	// when available, falling back to gVisor (or configured RuntimeFallback).
	RuntimeAuto        = "auto"
	RuntimeGVisor      = "gvisor"
	RuntimeMicroVM     = "microvm"
	RuntimeKata        = "kata"
	RuntimeKataFC      = "kata-fc"
	RuntimeKataQEMU    = "kata-qemu"
	RuntimeKataCLH     = "kata-clh"
	RuntimeFirecracker = "firecracker"
	RuntimePod         = "pod"

	IsolationTierMicroVM     = "microvm"
	IsolationTierGVisor      = "gvisor"
	IsolationTierHardenedPod = "hardened-pod"

	DefaultHarness               = HarnessCodex
	DefaultRuntimeClassName      = RuntimeGVisor
	DefaultRuntimeFallback       = RuntimeGVisor
	DefaultSandboxImage          = "ghcr.io/kubebee-com/sre-agent-sandbox:latest"
	DefaultSandboxNamespace      = "sre"
	DefaultPlanServiceAccount    = "sre-agent-solver-ro"
	DefaultApplyServiceAccount   = "sre-agent-solver-exec"
	DefaultOpenAISecretName      = "sre-openai-secrets"
	DefaultGitOpsBaseBranch      = "main"
	DefaultGitOpsBranchPrefix    = "sre-fix/"
	DefaultAutoPRMinConfidence   = 0.75
	DefaultAutoPRMaxOpen         = 5
	DefaultTimeout               = 10 * time.Minute
	DefaultVerifyTimeout         = 45 * time.Second
	DefaultTTLSecondsAfterFinish = int32(600)
	DefaultCPURequest            = "250m"
	DefaultCPULimit              = "2"
	DefaultMemoryRequest         = "512Mi"
	DefaultMemoryLimit           = "2Gi"
	MaxCapturedLogBytes          = 512 * 1024

	GuardrailKubePort        = 18080
	GuardrailLLMPort         = 18081
	GuardrailGitOpsPort      = 18082
	GuardrailObsPort         = 18083
	GuardrailEgressProxyPort = 18128
)

// DefaultMicroVMRuntimeClasses lists Kata/Firecracker RuntimeClasses in
// priority order for automatic microVM selection.
var DefaultMicroVMRuntimeClasses = []string{
	RuntimeKataFC,
	RuntimeFirecracker,
	RuntimeKataQEMU,
	RuntimeKataCLH,
	RuntimeKata,
}

// DefaultAutoRuntimeClasses lists RuntimeClasses in priority order when
// RuntimeClassName is set to "auto".
var DefaultAutoRuntimeClasses = []string{
	RuntimeKataFC,
	RuntimeFirecracker,
	RuntimeKataQEMU,
	RuntimeKataCLH,
	RuntimeKata,
	RuntimeGVisor,
	"runsc",
}

// Config controls how Kubebee launches AI agent harnesses to create solutions
// and apply approved remediations.
type Config struct {
	Enabled                   bool
	DefaultHarness            HarnessKind
	AllowedHarnesses          []HarnessKind
	SandboxMode               SandboxMode
	Namespace                 string
	Image                     string
	RuntimeClassName          string
	RuntimeFallback           string
	PreferredRuntimes         []string
	ProxyEnabled              bool
	DisableProxy              bool
	ProxyImage                string
	EgressProxyURL            string
	AllowedEgressHosts        []string
	PlanServiceAccount        string
	ApplyServiceAccount       string
	OpenAISecretName          string
	GitOpsRepoURL             string
	GitOpsSecretName          string
	GitOpsBaseBranch          string
	GitOpsBranchPrefix        string
	GitOpsToken               string `json:"-" yaml:"-"`
	Repos                     []GitRepoConfig
	ReposJSON                 string
	DenyPaths                 []string
	AutoPREnabled             bool
	AutoPRDraft               bool
	AutoPRMinConfidence       float64
	AutoPRMaxOpen             int
	AutoPRCategories          []string
	AutoPRCloseResolved       bool
	AutoPRAutoMerge           bool
	AutoPRAutoMergeCategories []string
	PrometheusURL             string
	AlertmanagerURL           string
	GitHubAppID               string
	GitHubAppInstallationID   string
	GitHubAppPrivateKey       string `json:"-" yaml:"-"`
	Timeout                   time.Duration
	VerifyTimeout             time.Duration
	TTLSecondsAfterFinished   int32
	CPURequest                string
	CPULimit                  string
	MemoryRequest             string
	MemoryLimit               string
	CodexBinary               string
	AgyBinary                 string
	Model                     string
	ReasoningEffort           string
	WireAPI                   string
	APIEndpoint               string
	SecretValues              []string `json:"-" yaml:"-"`
}

// Normalized returns a copy of Config populated with safe defaults.
func (c Config) Normalized() Config {
	out := c
	if out.DefaultHarness == "" {
		out.DefaultHarness = DefaultHarness
	} else {
		out.DefaultHarness = HarnessKind(strings.ToLower(strings.TrimSpace(string(out.DefaultHarness))))
	}
	if len(out.AllowedHarnesses) == 0 {
		out.AllowedHarnesses = []HarnessKind{HarnessCodex, HarnessAgy}
	}
	if out.SandboxMode == "" {
		if out.Enabled {
			out.SandboxMode = SandboxModeK8sJob
		} else {
			out.SandboxMode = SandboxModeDisabled
		}
	} else {
		out.SandboxMode = SandboxMode(strings.ToLower(strings.TrimSpace(string(out.SandboxMode))))
	}
	if out.DisableProxy {
		out.ProxyEnabled = false
	} else if !out.ProxyEnabled && out.SandboxMode == SandboxModeK8sJob {
		out.ProxyEnabled = true
	}
	if strings.TrimSpace(out.Namespace) == "" {
		out.Namespace = DefaultSandboxNamespace
	}
	if strings.TrimSpace(out.Image) == "" {
		out.Image = DefaultSandboxImage
	}
	if strings.TrimSpace(out.ProxyImage) == "" {
		out.ProxyImage = out.Image
	}
	if strings.TrimSpace(out.RuntimeFallback) == "" {
		out.RuntimeFallback = DefaultRuntimeFallback
	}
	if strings.TrimSpace(out.PlanServiceAccount) == "" {
		out.PlanServiceAccount = DefaultPlanServiceAccount
	}
	if strings.TrimSpace(out.ApplyServiceAccount) == "" {
		out.ApplyServiceAccount = DefaultApplyServiceAccount
	}
	if strings.TrimSpace(out.OpenAISecretName) == "" {
		out.OpenAISecretName = DefaultOpenAISecretName
	}
	if strings.TrimSpace(out.GitOpsBaseBranch) == "" {
		out.GitOpsBaseBranch = DefaultGitOpsBaseBranch
	}
	if strings.TrimSpace(out.GitOpsBranchPrefix) == "" {
		out.GitOpsBranchPrefix = DefaultGitOpsBranchPrefix
	}
	if out.Timeout <= 0 {
		out.Timeout = DefaultTimeout
	}
	if out.VerifyTimeout <= 0 {
		out.VerifyTimeout = DefaultVerifyTimeout
	}
	if out.TTLSecondsAfterFinished <= 0 {
		out.TTLSecondsAfterFinished = DefaultTTLSecondsAfterFinish
	}
	if strings.TrimSpace(out.CPURequest) == "" {
		out.CPURequest = DefaultCPURequest
	}
	if strings.TrimSpace(out.CPULimit) == "" {
		out.CPULimit = DefaultCPULimit
	}
	if strings.TrimSpace(out.MemoryRequest) == "" {
		out.MemoryRequest = DefaultMemoryRequest
	}
	if strings.TrimSpace(out.MemoryLimit) == "" {
		out.MemoryLimit = DefaultMemoryLimit
	}
	if strings.TrimSpace(out.CodexBinary) == "" {
		out.CodexBinary = "codex"
	}
	if strings.TrimSpace(out.AgyBinary) == "" {
		out.AgyBinary = "agy"
	}
	if strings.TrimSpace(out.GitOpsToken) != "" {
		out.SecretValues = append(append([]string(nil), out.SecretValues...), out.GitOpsToken)
	}
	if strings.TrimSpace(out.GitHubAppPrivateKey) != "" {
		out.SecretValues = append(append([]string(nil), out.SecretValues...), out.GitHubAppPrivateKey)
	}
	if len(out.Repos) == 0 && strings.TrimSpace(out.ReposJSON) != "" {
		if parsed, err := ParseGitRepoConfigs(out.ReposJSON); err == nil {
			out.Repos = parsed
		}
	}
	if len(out.DenyPaths) == 0 {
		out.DenyPaths = DefaultDenyPathPatterns()
	}
	if out.AutoPRMinConfidence <= 0 || out.AutoPRMinConfidence > 1 {
		out.AutoPRMinConfidence = DefaultAutoPRMinConfidence
	}
	if out.AutoPRMaxOpen <= 0 {
		out.AutoPRMaxOpen = DefaultAutoPRMaxOpen
	}
	return out
}

// Validate checks configuration invariants before starting the runner.
func (c Config) Validate() error {
	norm := c.Normalized()
	if !norm.Enabled || norm.SandboxMode == SandboxModeDisabled {
		return nil
	}
	if _, err := ParseHarnessKind(string(norm.DefaultHarness)); err != nil {
		return err
	}
	switch norm.SandboxMode {
	case SandboxModeK8sJob, SandboxModeLocal:
	default:
		return fmt.Errorf("unsupported agent sandbox mode %q (want k8s-job or local)", norm.SandboxMode)
	}
	return nil
}

// ParseHarnessKind validates and normalizes a user-supplied harness identifier.
// An empty string selects the default harness ("codex").
func ParseHarnessKind(raw string) (HarnessKind, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return DefaultHarness, nil
	}
	switch HarnessKind(trimmed) {
	case HarnessCodex, HarnessAgy:
		return HarnessKind(trimmed), nil
	default:
		return "", fmt.Errorf("unsupported agent harness %q (supported: codex, agy)", raw)
	}
}

// ResolveHarness resolves an explicit request harness against the configured
// default and allowlist.
func (c Config) ResolveHarness(requested string) (HarnessKind, error) {
	norm := c.Normalized()
	var kind HarnessKind
	var err error
	if strings.TrimSpace(requested) == "" {
		kind = norm.DefaultHarness
	} else {
		kind, err = ParseHarnessKind(requested)
		if err != nil {
			return "", err
		}
	}
	for _, allowed := range norm.AllowedHarnesses {
		if allowed == kind {
			return kind, nil
		}
	}
	return "", fmt.Errorf("agent harness %q is not enabled in this cluster", kind)
}

// Solution is the structured remediation plan generated by a read-only agent
// run for human review prior to approval.
type Solution struct {
	Harness          HarnessKind       `json:"harness"`
	SandboxRuntime   string            `json:"sandbox_runtime"`
	Summary          string            `json:"summary"`
	RootCause        string            `json:"root_cause"`
	RemediationPlan  string            `json:"remediation_plan"`
	ActionType       triage.ActionType `json:"action_type"`
	ProposedCommands []string          `json:"proposed_commands,omitempty"`
	GitOpsPatch      string            `json:"gitops_patch,omitempty"`
	TargetRepo       string            `json:"target_repo,omitempty"`
	VerificationPlan string            `json:"verification_plan,omitempty"`
	RollbackPlan     string            `json:"rollback_plan,omitempty"`
	ConfidenceScore  float64           `json:"confidence_score"`
	JobName          string            `json:"job_name,omitempty"`
	RawOutput        string            `json:"-"`
}

// ToDiagnosis converts a reviewed agent Solution into a Kubebee Diagnosis so it
// flows seamlessly through the existing Proposal / Approve / Reject workflow.
func (s *Solution) ToDiagnosis(issue *scanner.Issue) *triage.Diagnosis {
	if s == nil {
		return nil
	}
	issueID := ""
	severity := scanner.SeverityHigh
	if issue != nil {
		issueID = issue.ID
		if issue.Severity != "" {
			severity = issue.Severity
		}
	}
	actionType := s.ActionType
	if actionType == "" {
		actionType = triage.ActionAgentRemediation
	}
	proposedCmd := normalizeProposedCommand(
		actionType,
		s.ProposedCommands,
		fmt.Sprintf("# agent-harness %s (%s): execute approved plan", s.Harness, s.SandboxRuntime),
	)
	providerName := fmt.Sprintf("Agent Harness (%s / %s)", s.Harness, s.SandboxRuntime)
	return &triage.Diagnosis{
		IssueID:          issueID,
		Summary:          s.Summary,
		RootCause:        s.RootCause,
		Severity:         severity,
		RemediationPlan:  s.RemediationPlan,
		ActionType:       actionType,
		ProposedCommand:  proposedCmd,
		ConfidenceScore:  s.ConfidenceScore,
		ProviderName:     providerName,
		AgentHarness:     string(s.Harness),
		SandboxRuntime:   s.SandboxRuntime,
		ProposedCommands: append([]string(nil), s.ProposedCommands...),
		GitOpsPatch:      s.GitOpsPatch,
		TargetRepo:       s.TargetRepo,
		VerificationPlan: s.VerificationPlan,
		RollbackPlan:     s.RollbackPlan,
		AgentJobName:     s.JobName,
	}
}

func normalizeProposedCommand(actionType triage.ActionType, proposed []string, fallback string) string {
	if actionType == triage.ActionAgentRemediation || len(proposed) == 0 {
		return fallback
	}
	cand := strings.TrimSpace(proposed[0])
	if err := triage.ValidateProposedCommand(cand); err == nil {
		return cand
	}
	if actionType != triage.ActionManual && actionType != triage.ActionGitOpsPR {
		return cand
	}
	// Manual and GitOpsPR proposals are informational guides (Executor treats them as
	// non-executable). Comment-prefix non-allowlisted single-line instructions so
	// ValidateDiagnosis continues enforcing credential/control-char checks without rejecting
	// valid guidance like "vault status" or prose runbooks, while malformed kubectl/git or
	// multiline strings still fail closed.
	firstToken := ""
	if fields := strings.Fields(cand); len(fields) > 0 {
		firstToken = fields[0]
	}
	if !strings.HasPrefix(cand, "#") &&
		firstToken != "kubectl" &&
		firstToken != "git" &&
		!strings.ContainsAny(cand, "\r\n") {
		return "# " + cand
	}
	return cand
}

// ApplyRequest describes an approved proposal to be executed by a sandboxed
// AI agent harness.
type ApplyRequest struct {
	ProposalID       string
	IssueID          string
	Namespace        string
	Kind             string
	Name             string
	ApprovedBy       string
	Harness          HarnessKind
	Summary          string
	RootCause        string
	RemediationPlan  string
	ProposedCommand  string
	ProposedCommands []string
	GitOpsPatch      string
	TargetRepo       string
	VerificationPlan string
	RollbackPlan     string
}

// PRRequest describes an autonomous PhasePR request that inspects the cluster
// read-only, edits the matched repository on a deterministic sre-fix/* branch,
// runs repository validation checks, and opens or updates a GitHub PR.
type PRRequest struct {
	ProposalID       string
	Issue            *scanner.Issue
	Harness          HarnessKind
	TargetRepo       string
	Branch           string
	Draft            bool
	AutoMerge        bool
	Labels           []string
	Summary          string
	RootCause        string
	RemediationPlan  string
	GitOpsPatch      string
	VerificationPlan string
	RollbackPlan     string
}

// PRResult reports the outcome of an autonomous PhasePR sandbox run.
type PRResult struct {
	RepoKey       string `json:"repo_key,omitempty"`
	RepoURL       string `json:"repo_url,omitempty"`
	Branch        string `json:"branch,omitempty"`
	PRURL         string `json:"pr_url,omitempty"`
	PRNumber      int    `json:"pr_number,omitempty"`
	Draft         bool   `json:"draft,omitempty"`
	Reused        bool   `json:"reused,omitempty"`
	SkippedClosed bool   `json:"skipped_closed,omitempty"`
	AutoMerged    bool   `json:"auto_merged,omitempty"`
	Summary       string `json:"summary,omitempty"`
	JobName       string `json:"job_name,omitempty"`
}

// PRLookupResult describes an existing GitHub pull request discovered before
// launching a PhasePlan or PhasePR sandbox Job.
type PRLookupResult struct {
	Found    bool
	State    string // "open" or "closed"
	Merged   bool
	PRURL    string
	PRNumber int
	Branch   string
	Draft    bool
}

// PRRunner extends Runner with autonomous read-only-cluster + branch-scoped
// GitOps PR creation and lifecycle closing (PhasePR).
type PRRunner interface {
	Runner
	CreateAndOpenPR(ctx context.Context, req PRRequest) (*PRResult, error)
	ClosePullRequest(ctx context.Context, repoKey string, prNumber int, comment string) error
}

// PRChecker is an optional PRRunner capability that checks GitHub for an
// already-open or human-closed pull request before spawning a sandbox Job.
type PRChecker interface {
	CheckExistingPR(ctx context.Context, repoKey, branch, branchStem string) (*PRLookupResult, error)
}

// SolutionRequest describes a Phase 1 read-only investigation request,
// optionally carrying prior proposal context and human operator guidance
// (for "Suggest different action" re-investigations).
type SolutionRequest struct {
	Issue             *scanner.Issue
	Harness           HarnessKind
	UserGuidance      string
	PreviousSummary   string
	PreviousRootCause string
	PreviousPlan      string
	PreviousCommands  []string
	PreviousPatch     string
	Revision          uint64
}

// Runner creates solutions (Phase 1, read-only) and executes approved
// solutions (Phase 2, approval-gated) using a sandboxed AI agent harness.
type Runner interface {
	Config() Config
	CreateSolution(ctx context.Context, issue *scanner.Issue, harness HarnessKind) (*Solution, error)
	ApplySolution(ctx context.Context, req ApplyRequest) (string, error)
}

// GuidanceRunner extends Runner for operator-guided re-investigation ("Suggest
// different action") while keeping the core Runner interface compact.
type GuidanceRunner interface {
	Runner
	CreateSolutionWithGuidance(ctx context.Context, req SolutionRequest) (*Solution, error)
}

// CreateSolutionWithGuidance invokes GuidanceRunner when supported, or falls
// back to augmenting a copy of req.Issue with operator guidance for plain
// Runner implementations.
func CreateSolutionWithGuidance(ctx context.Context, runner Runner, req SolutionRequest) (*Solution, error) {
	if runner == nil {
		return nil, fmt.Errorf("agent runner is unavailable")
	}
	if guided, ok := runner.(GuidanceRunner); ok {
		return guided.CreateSolutionWithGuidance(ctx, req)
	}
	if req.Issue == nil {
		return nil, fmt.Errorf("issue is required")
	}
	augmented := *req.Issue
	if g := strings.TrimSpace(req.UserGuidance); g != "" {
		if strings.TrimSpace(augmented.Details) != "" {
			augmented.Details += "\n\n"
		}
		augmented.Details += "Operator Guidance (Suggest different action): " + g
	}
	return runner.CreateSolution(ctx, &augmented, req.Harness)
}
