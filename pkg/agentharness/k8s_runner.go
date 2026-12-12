package agentharness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const (
	promptMountDir  = "/etc/sre-solver"
	promptFileName  = "prompt.txt"
	promptMountPath = promptMountDir + "/" + promptFileName
	jobPollInterval = 2 * time.Second
)

// K8sJobRunner executes AI agent harnesses (`codex` default, or `agy`) inside
// ephemeral hardened Kubernetes Jobs isolated by a configurable RuntimeClass
// (gVisor by default, or Kata/Firecracker microVM where KVM is available).
type K8sJobRunner struct {
	client       kubernetes.Interface
	cfg          Config
	pollInterval time.Duration
	logFetcher   func(ctx context.Context, namespace, podName, container string) (string, error)
	prChecker    func(ctx context.Context, repoKey, branch, branchStem string) (*PRLookupResult, error)
}

func NewK8sJobRunner(client kubernetes.Interface, cfg Config) *K8sJobRunner {
	r := &K8sJobRunner{
		client:       client,
		cfg:          cfg.Normalized(),
		pollInterval: jobPollInterval,
	}
	r.logFetcher = r.fetchPodLogs
	return r
}

func (r *K8sJobRunner) Config() Config {
	return r.cfg
}

func runtimeDisplayLabel(runtimeClass string) string {
	if rt := strings.TrimSpace(runtimeClass); rt != "" {
		return rt
	}
	return RuntimePod
}

func (r *K8sJobRunner) sandboxRuntimeLabel() string {
	return runtimeDisplayLabel(r.cfg.RuntimeClassName)
}

func (r *K8sJobRunner) CreateSolution(ctx context.Context, issue *scanner.Issue, requested HarnessKind) (*Solution, error) {
	return r.CreateSolutionWithGuidance(ctx, SolutionRequest{
		Issue:   issue,
		Harness: requested,
	})
}

func (r *K8sJobRunner) CreateSolutionWithGuidance(ctx context.Context, req SolutionRequest) (*Solution, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("kubernetes client is unavailable for agent sandbox runner")
	}
	if req.Issue == nil {
		return nil, errors.New("issue is required")
	}
	harness, err := r.cfg.ResolveHarness(string(req.Harness))
	if err != nil {
		return nil, err
	}
	resolvedRuntime, isolationTier, err := ResolveRuntimeClass(ctx, r.client, r.cfg)
	if err != nil {
		return nil, err
	}
	prompt := BuildPlanPromptWithRequest(req, r.cfg.GitOpsRepoURL, r.cfg.SecretValues...)
	extraLabels := map[string]string{
		"sre.kubebee.com/issue-id": sanitizeLabelValue(req.Issue.ID),
	}
	jobName, rawOutput, err := r.runJobWithRuntime(ctx, harness, PhasePlan, prompt, resolvedRuntime, isolationTier, extraLabels)
	if err != nil {
		return nil, err
	}
	solution, err := ParseSolutionOutput(rawOutput, harness, runtimeDisplayLabel(resolvedRuntime), r.cfg.SecretValues...)
	if err != nil {
		return nil, err
	}
	solution.JobName = jobName
	return solution, nil
}

func (r *K8sJobRunner) ApplySolution(ctx context.Context, req ApplyRequest) (string, error) {
	if r == nil || r.client == nil {
		return "", errors.New("kubernetes client is unavailable for agent sandbox runner")
	}
	if strings.TrimSpace(req.ProposalID) == "" {
		return "", errors.New("proposal ID is required")
	}
	if strings.TrimSpace(req.ApprovedBy) == "" {
		return "", errors.New("approved actor is required before running apply agent")
	}
	harness, err := r.cfg.ResolveHarness(string(req.Harness))
	if err != nil {
		return "", err
	}
	resolvedRuntime, isolationTier, err := ResolveRuntimeClass(ctx, r.client, r.cfg)
	if err != nil {
		return "", err
	}
	prompt := BuildApplyPrompt(req, r.cfg.GitOpsRepoURL, r.cfg.SecretValues...)
	jobName, rawOutput, err := r.runJobWithRuntime(ctx, harness, PhaseApply, prompt, resolvedRuntime, isolationTier, map[string]string{
		"sre.kubebee.com/proposal-id": sanitizeLabelValue(req.ProposalID),
	})
	if err != nil {
		return "", err
	}
	rtLabel := runtimeDisplayLabel(resolvedRuntime)
	redactor := sanitizer.RedactorForSecrets(r.cfg.SecretValues...)
	summary := strings.TrimSpace(redactor.SanitizeText(rawOutput))
	if summary == "" {
		return fmt.Sprintf("Agent harness %s (%s) completed job %s", harness, rtLabel, jobName), nil
	}
	if len(summary) > 4000 {
		summary = summary[len(summary)-4000:]
	}
	return fmt.Sprintf("Agent harness %s (%s, job %s): %s", harness, rtLabel, jobName, summary), nil
}

// CreateAndOpenPR executes an autonomous PhasePR Job: the sandbox gets strictly
// read-only Kubernetes RBAC (PlanServiceAccount) and branch-scoped GitOps PR
// access via guardrail-proxy.
func (r *K8sJobRunner) CreateAndOpenPR(ctx context.Context, req PRRequest) (*PRResult, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("kubernetes client is unavailable for agent sandbox runner")
	}
	if req.Issue == nil {
		return nil, errors.New("issue is required for CreateAndOpenPR")
	}
	repos := r.cfg.EffectiveRepos()
	repo, ok := ResolveRepoForIssue(repos, req.TargetRepo, req.Issue)
	if !ok {
		return nil, errors.New("no GitOps repository configured for autonomous PR creation")
	}
	harness, err := r.cfg.ResolveHarness(string(req.Harness))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Branch) == "" {
		req.Branch = DeterministicPRBranch(repo.BranchPrefix, req.Issue)
	}
	resolvedRuntime, isolationTier, err := ResolveRuntimeClass(ctx, r.client, r.cfg)
	if err != nil {
		return nil, err
	}
	prompt := BuildPRPrompt(req, repo, r.cfg.DenyPaths, r.cfg.SecretValues...)
	extraLabels := map[string]string{
		"sre.kubebee.com/issue-id": sanitizeLabelValue(req.Issue.ID),
		"sre.kubebee.com/repo":     sanitizeLabelValue(repo.Key),
	}
	if strings.TrimSpace(req.ProposalID) != "" {
		extraLabels["sre.kubebee.com/proposal-id"] = sanitizeLabelValue(req.ProposalID)
	}
	jobName, rawOutput, err := r.runJobWithRuntime(ctx, harness, PhasePR, prompt, resolvedRuntime, isolationTier, extraLabels)
	if err != nil {
		return nil, err
	}
	result, err := ParsePRResultOutputForRepo(rawOutput, repo.URL, r.cfg.SecretValues...)
	if err != nil {
		checkFn := r.CheckExistingPR
		if r.prChecker != nil {
			checkFn = r.prChecker
		}
		if lookup, lookupErr := checkFn(ctx, repo.Key, req.Branch, ""); lookupErr == nil && lookup != nil && lookup.Found {
			switch {
			case strings.EqualFold(lookup.State, "open"):
				result = &PRResult{
					RepoKey:  repo.Key,
					RepoURL:  repo.URL,
					Branch:   lookup.Branch,
					PRURL:    lookup.PRURL,
					PRNumber: lookup.PRNumber,
					Draft:    lookup.Draft,
					Summary:  fmt.Sprintf("Opened PR #%d: %s", lookup.PRNumber, lookup.PRURL),
				}
				err = nil
			case strings.EqualFold(lookup.State, "closed") && !lookup.Merged:
				result = &PRResult{
					RepoKey:       repo.Key,
					RepoURL:       repo.URL,
					Branch:        lookup.Branch,
					PRURL:         lookup.PRURL,
					PRNumber:      lookup.PRNumber,
					Draft:         lookup.Draft,
					SkippedClosed: true,
					Summary:       "Skipped reopening a PR previously closed by a human reviewer",
				}
				err = nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("parse PR result from job %s: %w", jobName, err)
		}
	}
	if result.RepoKey == "" {
		result.RepoKey = repo.Key
	}
	result.RepoURL = repo.URL
	if result.Branch == "" {
		result.Branch = req.Branch
	}
	if !result.Draft && req.Draft {
		result.Draft = true
	}
	result.JobName = jobName
	return result, nil
}

// ClosePullRequest comments on and closes an obsolete pull request once its
// underlying cluster issue has resolved.
func (r *K8sJobRunner) ClosePullRequest(ctx context.Context, repoKey string, prNumber int, comment string) error {
	if r == nil {
		return errors.New("agent sandbox runner is nil")
	}
	if prNumber <= 0 {
		return errors.New("valid PR number is required")
	}
	repos := r.cfg.EffectiveRepos()
	repo, ok := ResolveRepoForIssue(repos, repoKey, nil)
	if !ok {
		return fmt.Errorf("repository %q is not configured", repoKey)
	}
	token := strings.TrimSpace(r.cfg.GitOpsToken)
	if strings.TrimSpace(r.cfg.GitHubAppID) != "" && strings.TrimSpace(r.cfg.GitHubAppInstallationID) != "" && strings.TrimSpace(r.cfg.GitHubAppPrivateKey) != "" {
		if provider, err := NewGitHubAppTokenProvider(r.cfg.GitHubAppID, r.cfg.GitHubAppInstallationID, r.cfg.GitHubAppPrivateKey, "", nil); err == nil {
			if appTok, tokErr := provider.Token(ctx); tokErr == nil && appTok != "" {
				token = appTok
			}
		}
	}
	if token == "" {
		return errors.New("gitops token is not configured for PR closing")
	}
	return CloseGitHubPullRequest(ctx, nil, "", repo.URL, token, prNumber, comment)
}

// CheckExistingPR checks GitHub for an already-open or human-closed pull request
// matching branch or branchStem before spawning a sandbox Job.
func (r *K8sJobRunner) CheckExistingPR(ctx context.Context, repoKey, branch, branchStem string) (*PRLookupResult, error) {
	if r == nil {
		return &PRLookupResult{}, nil
	}
	repos := r.cfg.EffectiveRepos()
	repo, ok := ResolveRepoForIssue(repos, repoKey, nil)
	if !ok {
		return &PRLookupResult{}, nil
	}
	token := strings.TrimSpace(r.cfg.GitOpsToken)
	if strings.TrimSpace(r.cfg.GitHubAppID) != "" && strings.TrimSpace(r.cfg.GitHubAppInstallationID) != "" && strings.TrimSpace(r.cfg.GitHubAppPrivateKey) != "" {
		if provider, err := NewGitHubAppTokenProvider(r.cfg.GitHubAppID, r.cfg.GitHubAppInstallationID, r.cfg.GitHubAppPrivateKey, "", nil); err == nil {
			if appTok, tokErr := provider.Token(ctx); tokErr == nil && appTok != "" {
				token = appTok
			}
		}
	}
	if token == "" {
		return &PRLookupResult{}, nil
	}
	return LookupGitHubBranchPR(ctx, nil, "", repo.URL, token, branch, branchStem)
}

// BuildJobSpec constructs the hardened ephemeral Kubernetes Job manifest for
// an agent invocation. Exported so tests and operators can inspect or audit
// the exact pod security, guardrail proxy sidecar, and RuntimeClass spec.
func (r *K8sJobRunner) BuildJobSpec(jobName, configMapName string, harness HarnessKind, phase Phase, extraLabels map[string]string) (*batchv1.Job, error) {
	resolvedRuntime, isolationTier, err := ResolveRuntimeClass(context.Background(), r.client, r.cfg)
	if err != nil {
		return nil, err
	}
	return r.BuildJobSpecWithRuntime(jobName, configMapName, harness, phase, resolvedRuntime, isolationTier, extraLabels)
}

// BuildJobSpecWithRuntime constructs the hardened ephemeral Kubernetes Job
// manifest using an already-resolved RuntimeClassName and isolation tier.
func (r *K8sJobRunner) BuildJobSpecWithRuntime(jobName, configMapName string, harness HarnessKind, phase Phase, resolvedRuntime, isolationTier string, extraLabels map[string]string) (*batchv1.Job, error) {
	containerCmd, err := BuildContainerCommand(r.cfg, harness, phase, promptMountPath)
	if err != nil {
		return nil, err
	}

	serviceAccount := r.cfg.PlanServiceAccount
	// PhasePR strictly keeps the read-only PlanServiceAccount; only PhaseApply
	// (explicit human approval) receives ApplyServiceAccount.
	if phase == PhaseApply {
		serviceAccount = r.cfg.ApplyServiceAccount
	}
	if strings.TrimSpace(isolationTier) == "" {
		isolationTier = ClassifyIsolationTier(resolvedRuntime)
	}

	labels := map[string]string{
		"app.kubernetes.io/name":          "sre-agent-sandbox",
		"app.kubernetes.io/component":     "sre-agent-sandbox",
		"app.kubernetes.io/managed-by":    "kubebee-sre",
		"sre.kubebee.com/harness":         string(harness),
		"sre.kubebee.com/phase":           string(phase),
		"sre.kubebee.com/sandbox-runtime": sanitizeLabelValue(runtimeDisplayLabel(resolvedRuntime)),
		"sre.kubebee.com/isolation-tier":  sanitizeLabelValue(isolationTier),
	}
	for k, v := range extraLabels {
		if v != "" {
			labels[k] = sanitizeLabelValue(v)
		}
	}

	runAsNonRoot := true
	runAsUser := int64(10001)
	runAsGroup := int64(10001)
	fsGroup := int64(10001)
	allowPrivilegeEscalation := false
	readOnlyRootFS := true
	falseVal := false
	trueVal := true
	backoffLimit := int32(0)
	ttlSeconds := r.cfg.TTLSecondsAfterFinished
	activeDeadline := int64(r.cfg.Timeout.Seconds())
	if activeDeadline < 30 {
		activeDeadline = 30
	}
	tmpLimit := resource.MustParse("256Mi")
	workspaceLimit := resource.MustParse("512Mi")
	gitopsLimit := resource.MustParse("256Mi")
	proxyTmpLimit := resource.MustParse("64Mi")

	hardenedContainerSecCtx := &corev1.SecurityContext{
		AllowPrivilegeEscalation: &allowPrivilegeEscalation,
		ReadOnlyRootFilesystem:   &readOnlyRootFS,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}

	volumes := []corev1.Volume{
		{
			Name: "prompt",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: configMapName},
				},
			},
		},
		{
			Name: "tmp",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &tmpLimit},
			},
		},
		{
			Name: "workspace",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &workspaceLimit},
			},
		},
	}

	agentMounts := []corev1.VolumeMount{
		{Name: "prompt", MountPath: promptMountDir, ReadOnly: true},
		{Name: "tmp", MountPath: "/tmp"},
		{Name: "workspace", MountPath: "/workspace"},
	}

	repos := r.cfg.EffectiveRepos()
	gitopsRepo := strings.TrimSpace(r.cfg.GitOpsRepoURL)
	if gitopsRepo == "" && len(repos) > 0 {
		gitopsRepo = repos[0].URL
	}
	if gitopsRepo != "" {
		volumes = append(volumes, corev1.Volume{
			Name: "gitops",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &gitopsLimit},
			},
		})
		agentMounts = append(agentMounts, corev1.VolumeMount{
			Name:      "gitops",
			MountPath: "/workspace/gitops",
			ReadOnly:  phase == PhasePlan,
		})
	}
	hasMultiRepos := len(repos) > 1
	if hasMultiRepos {
		reposLimit := resource.MustParse("512Mi")
		volumes = append(volumes, corev1.Volume{
			Name: "gitops-repos",
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &reposLimit},
			},
		})
		agentMounts = append(agentMounts, corev1.VolumeMount{
			Name:      "gitops-repos",
			MountPath: "/workspace/repos",
			ReadOnly:  phase == PhasePlan,
		})
	}

	agentEnv := []corev1.EnvVar{
		{Name: "HOME", Value: "/workspace"},
		{Name: "CODEX_HOME", Value: "/workspace/.codex"},
		{Name: "TMPDIR", Value: "/tmp"},
		{Name: "SRE_AGENT_HARNESS", Value: string(harness)},
		{Name: "SRE_AGENT_PHASE", Value: string(phase)},
	}
	if model := strings.TrimSpace(r.cfg.Model); model != "" {
		agentEnv = append(agentEnv, corev1.EnvVar{Name: "OPENAI_MODEL", Value: model})
	}
	if wireAPI := strings.TrimSpace(r.cfg.WireAPI); wireAPI != "" {
		agentEnv = append(agentEnv, corev1.EnvVar{Name: "OPENAI_WIRE_API", Value: wireAPI})
	}
	if effort := strings.TrimSpace(r.cfg.ReasoningEffort); effort != "" {
		agentEnv = append(agentEnv, corev1.EnvVar{Name: "OPENAI_REASONING_EFFORT", Value: effort})
	}
	if gitopsRepo != "" {
		agentEnv = append(agentEnv,
			corev1.EnvVar{Name: "SRE_GITOPS_REPO_URL", Value: gitopsRepo},
			corev1.EnvVar{Name: "SRE_GITOPS_BASE_BRANCH", Value: r.cfg.GitOpsBaseBranch},
			corev1.EnvVar{Name: "SRE_GITOPS_BRANCH_PREFIX", Value: r.cfg.GitOpsBranchPrefix},
		)
	}
	if len(repos) > 0 {
		var repoSummary []string
		for _, rc := range repos {
			mountPath := "/workspace/gitops"
			if hasMultiRepos && !rc.Default && rc.Key != "default" {
				mountPath = "/workspace/repos/" + rc.Key
			}
			repoSummary = append(repoSummary, fmt.Sprintf("%s=%s", rc.Key, mountPath))
		}
		agentEnv = append(agentEnv, corev1.EnvVar{Name: "SRE_GITOPS_REPOS", Value: strings.Join(repoSummary, ",")})
	}

	var initContainers []corev1.Container
	var automountToken bool
	var enableServiceLinks *bool

	if r.cfg.ProxyEnabled {
		// Guardrail mode: never mount ServiceAccount tokens, Cluster ServiceLinks,
		// OPENAI_API_KEY, or GITOPS_TOKEN into the untrusted agent container.
		automountToken = false
		enableServiceLinks = &falseVal
		proxyToken := randomHex(16)
		proxyMode := int32(0o440)
		saExpiration := int64(3600)

		volumes = append(volumes,
			corev1.Volume{
				Name: "sa-token",
				VolumeSource: corev1.VolumeSource{
					Projected: &corev1.ProjectedVolumeSource{
						DefaultMode: &proxyMode,
						Sources: []corev1.VolumeProjection{
							{
								ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
									Path:              "token",
									ExpirationSeconds: &saExpiration,
								},
							},
							{
								ConfigMap: &corev1.ConfigMapProjection{
									LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"},
									Optional:             &trueVal,
									Items: []corev1.KeyToPath{
										{Key: "ca.crt", Path: "ca.crt"},
									},
								},
							},
						},
					},
				},
			},
			corev1.Volume{
				Name: "proxy-tmp",
				VolumeSource: corev1.VolumeSource{
					EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &proxyTmpLimit},
				},
			},
		)

		llmUpstream := strings.TrimSpace(r.cfg.APIEndpoint)
		agentLLMBase := ""
		if llmUpstream != "" {
			agentLLMBase = buildAgentProxyLLMBase(llmUpstream)
		}

		proxyEnv := []corev1.EnvVar{
			{Name: "SRE_AGENT_PHASE", Value: string(phase)},
			{Name: "SRE_PROXY_TOKEN", Value: proxyToken},
			{Name: "SRE_GITOPS_BASE_BRANCH", Value: r.cfg.GitOpsBaseBranch},
			{Name: "SRE_GITOPS_BRANCH_PREFIX", Value: r.cfg.GitOpsBranchPrefix},
		}
		if llmUpstream != "" {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "OPENAI_API_ENDPOINT", Value: llmUpstream})
		}
		if gitopsRepo != "" {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_GITOPS_REPO_URL", Value: gitopsRepo})
		}
		if len(repos) > 0 {
			if rawRepos, marshalErr := json.Marshal(repos); marshalErr == nil {
				proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_GITOPS_REPOS_JSON", Value: string(rawRepos)})
			}
		}
		if len(r.cfg.DenyPaths) > 0 {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_GITOPS_DENY_PATHS", Value: strings.Join(r.cfg.DenyPaths, ",")})
		}
		if r.cfg.AutoPRMaxOpen > 0 {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_GITOPS_MAX_OPEN_PRS", Value: fmt.Sprintf("%d", r.cfg.AutoPRMaxOpen)})
		}
		if r.cfg.AutoPRAutoMerge {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_GITOPS_AUTO_MERGE", Value: "true"})
		}
		if promURL := strings.TrimSpace(r.cfg.PrometheusURL); promURL != "" {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_PROMETHEUS_URL", Value: promURL})
		}
		if amURL := strings.TrimSpace(r.cfg.AlertmanagerURL); amURL != "" {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_ALERTMANAGER_URL", Value: amURL})
		}
		if up := strings.TrimSpace(r.cfg.EgressProxyURL); up != "" {
			proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "SRE_EGRESS_PROXY_URL", Value: up})
		}
		if len(r.cfg.AllowedEgressHosts) > 0 {
			proxyEnv = append(proxyEnv, corev1.EnvVar{
				Name:  "SRE_ALLOWED_EGRESS_HOSTS",
				Value: strings.Join(r.cfg.AllowedEgressHosts, ","),
			})
		}
		if secretName := strings.TrimSpace(r.cfg.OpenAISecretName); secretName != "" {
			proxyEnv = append(proxyEnv, corev1.EnvVar{
				Name: "OPENAI_API_KEY",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
						Key:                  "OPENAI_API_KEY",
						Optional:             &trueVal,
					},
				},
			})
		}
		if gitopsSecret := strings.TrimSpace(r.cfg.GitOpsSecretName); gitopsSecret != "" {
			// Optional read-only token (GITOPS_RO_TOKEN key) allows cloning private
			// GitOps repos in Phase 1 without mounting the write-capable GITOPS_TOKEN.
			proxyEnv = append(proxyEnv, corev1.EnvVar{
				Name: "GITOPS_RO_TOKEN",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: gitopsSecret},
						Key:                  "GITOPS_RO_TOKEN",
						Optional:             &trueVal,
					},
				},
			})
		}
		if phase == PhaseApply || phase == PhasePR {
			if gitopsSecret := strings.TrimSpace(r.cfg.GitOpsSecretName); gitopsSecret != "" {
				proxyEnv = append(proxyEnv,
					corev1.EnvVar{
						Name: "GITOPS_TOKEN",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: gitopsSecret},
								Key:                  "GITOPS_TOKEN",
								Optional:             &trueVal,
							},
						},
					},
					corev1.EnvVar{
						Name: "GITHUB_APP_ID",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: gitopsSecret},
								Key:                  "GITHUB_APP_ID",
								Optional:             &trueVal,
							},
						},
					},
					corev1.EnvVar{
						Name: "GITHUB_APP_INSTALLATION_ID",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: gitopsSecret},
								Key:                  "GITHUB_APP_INSTALLATION_ID",
								Optional:             &trueVal,
							},
						},
					},
					corev1.EnvVar{
						Name: "GITHUB_APP_PRIVATE_KEY",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: gitopsSecret},
								Key:                  "GITHUB_APP_PRIVATE_KEY",
								Optional:             &trueVal,
							},
						},
					},
				)
			} else if tok := strings.TrimSpace(r.cfg.GitOpsToken); tok != "" {
				proxyEnv = append(proxyEnv, corev1.EnvVar{Name: "GITOPS_TOKEN", Value: tok})
			}
		}

		proxyImage := strings.TrimSpace(r.cfg.ProxyImage)
		if proxyImage == "" {
			proxyImage = r.cfg.Image
		}
		alwaysRestart := corev1.ContainerRestartPolicyAlways
		initContainers = append(initContainers, corev1.Container{
			Name:            "guardrail-proxy",
			Image:           proxyImage,
			ImagePullPolicy: corev1.PullIfNotPresent,
			RestartPolicy:   &alwaysRestart,
			Command:         []string{"/usr/local/bin/sre-agent", "guardrail-proxy"},
			Env:             proxyEnv,
			Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("25m"),
					corev1.ResourceMemory: resource.MustParse("64Mi"),
				},
				Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("250m"),
					corev1.ResourceMemory: resource.MustParse("256Mi"),
				},
			},
			StartupProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					Exec: &corev1.ExecAction{
						Command: []string{"/usr/local/bin/sre-agent", "guardrail-proxy", "--healthcheck"},
					},
				},
				InitialDelaySeconds: 1,
				PeriodSeconds:       1,
				TimeoutSeconds:      3,
				FailureThreshold:    30,
			},
			SecurityContext: hardenedContainerSecCtx.DeepCopy(),
			VolumeMounts: []corev1.VolumeMount{
				{Name: "sa-token", MountPath: defaultProxySAProjectedDir, ReadOnly: true},
				{Name: "proxy-tmp", MountPath: "/tmp"},
			},
		})

		kubeProxyURL := fmt.Sprintf("https://127.0.0.1:%d", GuardrailKubePort)
		gitopsProxyURL := fmt.Sprintf("http://127.0.0.1:%d", GuardrailGitOpsPort)
		obsProxyURL := fmt.Sprintf("http://127.0.0.1:%d", GuardrailObsPort)
		egressProxyURL := fmt.Sprintf("http://127.0.0.1:%d", GuardrailEgressProxyPort)

		agentEnv = append(agentEnv,
			corev1.EnvVar{Name: "SRE_PROXY_TOKEN", Value: proxyToken},
			corev1.EnvVar{Name: "SRE_KUBE_PROXY_URL", Value: kubeProxyURL},
			corev1.EnvVar{Name: "KUBECONFIG", Value: "/workspace/.kube/config"},
			// Dummy loopback key: LLM proxy swaps it with real OPENAI_API_KEY.
			corev1.EnvVar{Name: "OPENAI_API_KEY", Value: proxyToken},
			corev1.EnvVar{Name: "SRE_GITOPS_PROXY_URL", Value: gitopsProxyURL},
			corev1.EnvVar{Name: "SRE_OBS_PROXY_URL", Value: obsProxyURL},
			corev1.EnvVar{Name: "HTTP_PROXY", Value: egressProxyURL},
			corev1.EnvVar{Name: "HTTPS_PROXY", Value: egressProxyURL},
			corev1.EnvVar{Name: "http_proxy", Value: egressProxyURL},
			corev1.EnvVar{Name: "https_proxy", Value: egressProxyURL},
			corev1.EnvVar{Name: "NO_PROXY", Value: "127.0.0.1,localhost"},
			corev1.EnvVar{Name: "no_proxy", Value: "127.0.0.1,localhost"},
			corev1.EnvVar{Name: "SWARM_EGRESS_REQUIRE_PROXY", Value: "1"},
			corev1.EnvVar{Name: "SWARM_EGRESS_PROXY", Value: fmt.Sprintf("127.0.0.1:%d,127.0.0.1:%d,127.0.0.1:%d,127.0.0.1:%d,127.0.0.1:%d", GuardrailKubePort, GuardrailLLMPort, GuardrailGitOpsPort, GuardrailObsPort, GuardrailEgressProxyPort)},
			corev1.EnvVar{Name: "SWARM_EGRESS_BLOCKED_DOMAINS", Value: "metadata.google.internal,metadata.goog"},
			corev1.EnvVar{Name: "LD_PRELOAD", Value: "/usr/local/lib/libsre_egress_guard.so"},
		)
		if agentLLMBase != "" {
			agentEnv = append(agentEnv,
				corev1.EnvVar{Name: "OPENAI_BASE_URL", Value: agentLLMBase},
				corev1.EnvVar{Name: "OPENAI_API_ENDPOINT", Value: agentLLMBase},
			)
		}

		if gitopsRepo != "" {
			var fetchScript strings.Builder
			fetchScript.WriteString(fmt.Sprintf(
				`mkdir -p /workspace/gitops && (git clone --depth=1 --branch "${SRE_GITOPS_BASE_BRANCH}" "http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:%d/git/" /workspace/gitops 2>/dev/null || git clone --depth=1 "http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:%d/git/" /workspace/gitops 2>/dev/null || echo "warning: gitops clone skipped (public access or GITOPS_RO_TOKEN required)" >&2)`,
				GuardrailGitOpsPort, GuardrailGitOpsPort,
			))
			fetchMounts := []corev1.VolumeMount{
				{Name: "tmp", MountPath: "/tmp"},
				{Name: "workspace", MountPath: "/workspace"},
				{Name: "gitops", MountPath: "/workspace/gitops"},
			}
			if hasMultiRepos {
				fetchMounts = append(fetchMounts, corev1.VolumeMount{Name: "gitops-repos", MountPath: "/workspace/repos"})
				for _, rc := range repos {
					if rc.Default || rc.Key == "default" {
						fetchScript.WriteString(fmt.Sprintf(`; ln -sfn /workspace/gitops /workspace/repos/%s`, rc.Key))
						continue
					}
					branch := rc.BaseBranch
					if branch == "" {
						branch = r.cfg.GitOpsBaseBranch
					}
					fetchScript.WriteString(fmt.Sprintf(
						`; mkdir -p /workspace/repos/%s && (git clone --depth=1 --branch %s "http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:%d/git/%s/" /workspace/repos/%s 2>/dev/null || git clone --depth=1 "http://x-access-token:${SRE_PROXY_TOKEN}@127.0.0.1:%d/git/%s/" /workspace/repos/%s 2>/dev/null || { rm -rf /workspace/repos/%s; echo "warning: repo %s clone skipped" >&2; })`,
						rc.Key, shellQuote(branch), GuardrailGitOpsPort, rc.Key, rc.Key, GuardrailGitOpsPort, rc.Key, rc.Key, rc.Key, rc.Key,
					))
				}
			}
			initContainers = append(initContainers, corev1.Container{
				Name:            "gitops-fetch",
				Image:           r.cfg.Image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"/bin/sh", "-ec", fetchScript.String()},
				Env: []corev1.EnvVar{
					{Name: "HOME", Value: "/workspace"},
					{Name: "TMPDIR", Value: "/tmp"},
					{Name: "SRE_PROXY_TOKEN", Value: proxyToken},
					{Name: "SRE_GITOPS_BASE_BRANCH", Value: r.cfg.GitOpsBaseBranch},
				},
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("25m"),
						corev1.ResourceMemory: resource.MustParse("64Mi"),
					},
					Limits: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("250m"),
						corev1.ResourceMemory: resource.MustParse("256Mi"),
					},
				},
				SecurityContext: hardenedContainerSecCtx.DeepCopy(),
				VolumeMounts:    fetchMounts,
			})
		}
	} else {
		automountToken = true
		if endpoint := strings.TrimSpace(r.cfg.APIEndpoint); endpoint != "" {
			agentEnv = append(agentEnv,
				corev1.EnvVar{Name: "OPENAI_BASE_URL", Value: endpoint},
				corev1.EnvVar{Name: "OPENAI_API_ENDPOINT", Value: endpoint},
			)
		}
		if secretName := strings.TrimSpace(r.cfg.OpenAISecretName); secretName != "" {
			agentEnv = append(agentEnv, corev1.EnvVar{
				Name: "OPENAI_API_KEY",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
						Key:                  "OPENAI_API_KEY",
						Optional:             &trueVal,
					},
				},
			})
		}
		if phase == PhaseApply && strings.TrimSpace(r.cfg.GitOpsSecretName) != "" {
			agentEnv = append(agentEnv, corev1.EnvVar{
				Name: "GITOPS_TOKEN",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: r.cfg.GitOpsSecretName},
						Key:                  "GITOPS_TOKEN",
						Optional:             &trueVal,
					},
				},
			})
		}
	}

	resources := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    parseQuantityOrDefault(r.cfg.CPURequest, DefaultCPURequest),
			corev1.ResourceMemory: parseQuantityOrDefault(r.cfg.MemoryRequest, DefaultMemoryRequest),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    parseQuantityOrDefault(r.cfg.CPULimit, DefaultCPULimit),
			corev1.ResourceMemory: parseQuantityOrDefault(r.cfg.MemoryLimit, DefaultMemoryLimit),
		},
	}

	podSpec := corev1.PodSpec{
		ServiceAccountName:           serviceAccount,
		AutomountServiceAccountToken: &automountToken,
		EnableServiceLinks:           enableServiceLinks,
		RestartPolicy:                corev1.RestartPolicyNever,
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: &runAsNonRoot,
			RunAsUser:    &runAsUser,
			RunAsGroup:   &runAsGroup,
			FSGroup:      &fsGroup,
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		Volumes:        volumes,
		InitContainers: initContainers,
		Containers: []corev1.Container{
			{
				Name:            "agent",
				Image:           r.cfg.Image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         containerCmd,
				WorkingDir:      "/workspace",
				Env:             agentEnv,
				Resources:       resources,
				SecurityContext: hardenedContainerSecCtx.DeepCopy(),
				VolumeMounts:    agentMounts,
			},
		},
	}
	if rt := strings.TrimSpace(resolvedRuntime); rt != "" {
		runtimeClass := rt
		podSpec.RuntimeClassName = &runtimeClass
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      jobName,
			Namespace: r.cfg.Namespace,
			Labels:    labels,
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            &backoffLimit,
			ActiveDeadlineSeconds:   &activeDeadline,
			TTLSecondsAfterFinished: &ttlSeconds,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
				},
				Spec: podSpec,
			},
		},
	}, nil
}

func buildAgentProxyLLMBase(upstream string) string {
	base := fmt.Sprintf("http://127.0.0.1:%d", GuardrailLLMPort)
	parsed, err := url.Parse(strings.TrimSpace(upstream))
	if err != nil {
		return base + "/v1"
	}
	trimmedPath := strings.TrimRight(parsed.Path, "/")
	if trimmedPath == "" {
		return base
	}
	return base + trimmedPath
}

func (r *K8sJobRunner) runJob(ctx context.Context, harness HarnessKind, phase Phase, prompt string, extraLabels map[string]string) (string, string, error) {
	resolvedRuntime, isolationTier, err := ResolveRuntimeClass(ctx, r.client, r.cfg)
	if err != nil {
		return "", "", err
	}
	return r.runJobWithRuntime(ctx, harness, phase, prompt, resolvedRuntime, isolationTier, extraLabels)
}

func (r *K8sJobRunner) runJobWithRuntime(ctx context.Context, harness HarnessKind, phase Phase, prompt, resolvedRuntime, isolationTier string, extraLabels map[string]string) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	suffix := randomHex(4)
	jobName := fmt.Sprintf("sre-solver-%s-%s-%s", phase, harness, suffix)
	cmName := jobName + "-prompt"

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmName,
			Namespace: r.cfg.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/component":  "sre-agent-sandbox",
				"app.kubernetes.io/managed-by": "kubebee-sre",
			},
		},
		Data: map[string]string{
			promptFileName: prompt,
		},
	}
	if _, err := r.client.CoreV1().ConfigMaps(r.cfg.Namespace).Create(runCtx, cm, metav1.CreateOptions{}); err != nil {
		return "", "", fmt.Errorf("create solver prompt configmap: %w", err)
	}
	keepPromptConfigMap := false
	defer func() {
		if keepPromptConfigMap {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_ = r.client.CoreV1().ConfigMaps(r.cfg.Namespace).Delete(cleanupCtx, cmName, metav1.DeleteOptions{})
	}()

	job, err := r.BuildJobSpecWithRuntime(jobName, cmName, harness, phase, resolvedRuntime, isolationTier, extraLabels)
	if err != nil {
		return "", "", err
	}
	createdJob, err := r.client.BatchV1().Jobs(r.cfg.Namespace).Create(runCtx, job, metav1.CreateOptions{})
	if err != nil {
		return "", "", fmt.Errorf("create solver job: %w", err)
	}
	// Tie ConfigMap lifetime to the Job via OwnerReference so completed Pods/Jobs
	// waiting on TTL cleanup do not reference a deleted ConfigMap.
	if attached, _ := r.attachPromptConfigMapOwner(runCtx, cmName, createdJob); attached {
		keepPromptConfigMap = true
	}

	pollInterval := r.pollInterval
	if pollInterval <= 0 {
		pollInterval = jobPollInterval
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		current, err := r.client.BatchV1().Jobs(r.cfg.Namespace).Get(runCtx, jobName, metav1.GetOptions{})
		if err != nil {
			return jobName, "", fmt.Errorf("get solver job %s: %w", jobName, err)
		}
		if current.Status.Succeeded > 0 {
			output, logErr := r.readJobPodLogs(runCtx, jobName)
			if logErr != nil {
				return jobName, "", logErr
			}
			return jobName, output, nil
		}
		if current.Status.Failed > 0 {
			output, _ := r.readJobPodLogs(runCtx, jobName)
			redactor := sanitizer.RedactorForSecrets(r.cfg.SecretValues...)
			snippet := strings.TrimSpace(redactor.SanitizeText(output))
			if len(snippet) > 512 {
				snippet = snippet[len(snippet)-512:]
			}
			if snippet != "" {
				return jobName, output, fmt.Errorf("solver job %s failed: %s", jobName, snippet)
			}
			return jobName, output, fmt.Errorf("solver job %s failed", jobName)
		}
		select {
		case <-runCtx.Done():
			return jobName, "", fmt.Errorf("solver job %s timed out or cancelled: %w", jobName, runCtx.Err())
		case <-ticker.C:
		}
	}
}

func (r *K8sJobRunner) attachPromptConfigMapOwner(ctx context.Context, cmName string, job *batchv1.Job) (bool, error) {
	if r == nil || r.client == nil || job == nil || job.UID == "" {
		return false, nil
	}
	isController := true
	blockOwnerDeletion := true
	patchPayload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"ownerReferences": []metav1.OwnerReference{{
				APIVersion:         "batch/v1",
				Kind:               "Job",
				Name:               job.Name,
				UID:                job.UID,
				Controller:         &isController,
				BlockOwnerDeletion: &blockOwnerDeletion,
			}},
		},
	})
	if err != nil {
		return false, err
	}
	if _, err := r.client.CoreV1().ConfigMaps(r.cfg.Namespace).Patch(
		ctx,
		cmName,
		types.MergePatchType,
		patchPayload,
		metav1.PatchOptions{},
	); err != nil {
		return false, err
	}
	return true, nil
}

func (r *K8sJobRunner) readJobPodLogs(ctx context.Context, jobName string) (string, error) {
	pods, err := r.client.CoreV1().Pods(r.cfg.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: "job-name=" + jobName,
	})
	if err != nil {
		return "", fmt.Errorf("list pods for solver job %s: %w", jobName, err)
	}
	if len(pods.Items) == 0 {
		return "", fmt.Errorf("no pods found for solver job %s", jobName)
	}
	podName := pods.Items[0].Name
	if r.logFetcher != nil {
		return r.logFetcher(ctx, r.cfg.Namespace, podName, "agent")
	}
	return r.fetchPodLogs(ctx, r.cfg.Namespace, podName, "agent")
}

func (r *K8sJobRunner) fetchPodLogs(ctx context.Context, namespace, podName, container string) (string, error) {
	limitBytes := int64(MaxCapturedLogBytes)
	req := r.client.CoreV1().Pods(namespace).GetLogs(podName, &corev1.PodLogOptions{
		Container:  container,
		LimitBytes: &limitBytes,
	})
	stream, err := req.Stream(ctx)
	if err != nil {
		return "", fmt.Errorf("stream logs for solver pod %s: %w", podName, err)
	}
	defer func() { _ = stream.Close() }()
	data, err := io.ReadAll(io.LimitReader(stream, MaxCapturedLogBytes))
	if err != nil {
		return "", fmt.Errorf("read logs for solver pod %s: %w", podName, err)
	}
	return string(data), nil
}

func parseQuantityOrDefault(raw, fallback string) resource.Quantity {
	if q, err := resource.ParseQuantity(strings.TrimSpace(raw)); err == nil {
		return q
	}
	return resource.MustParse(fallback)
}

func sanitizeLabelValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range trimmed {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 63 {
			break
		}
	}
	out := strings.Trim(b.String(), "-_.")
	if out == "" {
		return "unknown"
	}
	return out
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
	}
	return hex.EncodeToString(buf)
}
