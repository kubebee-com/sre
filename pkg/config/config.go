package config

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/kubebee-com/sre/pkg/scanplan"
	"github.com/kubebee-com/sre/pkg/scheduler"
)

const (
	DefaultMaxBodyBytes                   int64 = 1 << 20
	DefaultRequestsPerMinute                    = 600
	DefaultRequestBurst                         = 20
	DefaultCacheTTL                             = 15 * time.Minute
	DefaultCacheMaxEntries                      = 256
	DefaultCacheMaxValueBytes                   = 1 << 20
	DefaultPlaybookLearningMode                 = "AUTO_DRAFT"
	DefaultPlaybookMinConfidence                = 0.7
	DefaultPlaybookMaxSourceBytes               = 64 << 10
	DefaultPlaybookMaxStepCount                 = 8
	DefaultPlaybookMaxTotalTextBytes            = 256 << 10
	DefaultBarkGroup                            = "Kubebee SRE"
	DefaultBarkSound                            = "minuet"
	DefaultBarkAllowedHTTPSHosts                = "api.day.app,bark.kubeb.com"
	DefaultBarkAllowedInternalHosts             = "bark,bark.bark,bark.bark.svc.cluster.local,bark-server,quant-bark-server,bark-server.quantvibe,bark-server.quantvibe.svc.cluster.local"
	DefaultAgentSolverHarness                   = "codex"
	DefaultAgentSolverMode                      = "k8s-job"
	DefaultAgentSolverRuntimeClass              = "gvisor"
	DefaultAgentSolverImage                     = "ghcr.io/kubebee-com/sre-agent-sandbox:latest"
	DefaultAgentSolverNamespace                 = "sre"
	DefaultAgentSolverPlanSA                    = "sre-agent-solver-ro"
	DefaultAgentSolverApplySA                   = "sre-agent-solver-exec"
	DefaultAgentSolverOpenAISecret              = "sre-openai-secrets"
	DefaultAgentSolverTimeout                   = 10 * time.Minute
	DefaultAgentSolverCodexBin                  = "codex"
	DefaultAgentSolverAgyBin                    = "agy"
	DefaultAgentSolverAutoMinOccurrences        = 2
	DefaultAgentSolverAutoMinAge                = 2 * time.Minute
	DefaultAgentSolverAutoMaxConcurrent         = 2
	DefaultAgentSolverAutoCooldown              = 30 * time.Minute
	DefaultAgentSolverRuntimeFallback           = "gvisor"
	DefaultAgentSolverGitOpsBaseBranch          = "main"
	DefaultAgentSolverGitOpsBranchPrefix        = "sre-fix/"
	DefaultAgentSolverAutoPRMinConfidence       = 0.75
	DefaultAgentSolverAutoPRMaxOpen             = 5
	DefaultAgentSolverAutoPRAutoMergeCats       = "AppUpdateAvailable"
	DefaultAgentSolverVerifyTimeout             = 45 * time.Second
	MaxPlaybookPolicyListItems                  = 32
	MaxPlaybookPolicyTextBytes                  = 128
	MaxPlaybookSourceBytes                      = 1 << 20
	MaxPlaybookStepCount                        = 32
	MaxPlaybookTotalTextBytes                   = 4 << 20
)

type Config struct {
	EventDrivenScanning            bool
	EventQueueCapacity             int
	EventDebounce                  time.Duration
	OpenAIEndpointAllowlist        []string
	Kubeconfig                     string
	Port                           int
	GRPCPort                       int
	GRPCTLSCertFile                string
	GRPCTLSKeyFile                 string
	GRPCTLSClientCAFile            string
	GRPCReflection                 bool
	ScanInterval                   time.Duration
	ScanJitter                     time.Duration
	LeaderElection                 bool
	LeaderElectionNamespace        string
	LeaderElectionID               string
	LeaderElectionIdentity         string
	EnableAWSEKS                   bool
	AWSRegion                      string
	EKSClusterName                 string
	Namespace                      string
	OpenAIProvider                 string
	OpenAIMode                     string
	OpenAIWireAPI                  string
	OpenAIReasoningEffort          string
	OpenAIAPIKey                   string `json:"-" yaml:"-"`
	OpenAIModel                    string
	OpenAIAPIEndpoint              string
	OpenAIOrganization             string
	OpenAIProxyURL                 string   `json:"-" yaml:"-"`
	OpenAIHeaders                  []string `json:"-" yaml:"-"`
	HarnessCommand                 string
	AgentSolverEnabled             bool
	AgentSolverHarness             string
	AgentSolverMode                string
	AgentSolverRuntimeClass        string
	AgentSolverImage               string
	AgentSolverNamespace           string
	AgentSolverPlanSA              string
	AgentSolverApplySA             string
	AgentSolverOpenAISecret        string
	AgentSolverGitOpsRepo          string
	AgentSolverGitOpsSecret        string
	AgentSolverTimeout             time.Duration
	AgentSolverCodexBin            string
	AgentSolverAgyBin              string
	AgentSolverAutoInvestigate     bool
	AgentSolverAutoMinOccurrences  int
	AgentSolverAutoMinAge          time.Duration
	AgentSolverAutoMaxConcurrent   int
	AgentSolverAutoCooldown        time.Duration
	AgentSolverRuntimeFallback     string
	AgentSolverProxyEnabled        bool
	AgentSolverProxyImage          string
	AgentSolverEgressProxyURL      string `json:"-" yaml:"-"`
	AgentSolverAllowedEgressHosts  []string
	AgentSolverGitOpsBaseBranch    string
	AgentSolverGitOpsBranchPrefix  string
	AgentSolverGitOpsToken         string `json:"-" yaml:"-"`
	AgentSolverReposJSON           string
	AgentSolverDenyPaths           []string
	AgentSolverAutoPREnabled       bool
	AgentSolverAutoPRDraft         bool
	AgentSolverAutoPRMinConfidence float64
	AgentSolverAutoPRMaxOpen       int
	AgentSolverAutoPRCategories    []string
	AgentSolverAutoPRCloseResolved bool
	AgentSolverAutoPRAutoMerge     bool
	AgentSolverAutoPRAutoMergeCats []string
	AgentSolverPrometheusURL       string
	AgentSolverAlertmanagerURL     string
	GitHubAppID                    string
	GitHubAppInstallationID        string
	GitHubAppPrivateKey            string `json:"-" yaml:"-"`
	AlertmanagerWebhookSecret      string `json:"-" yaml:"-"`
	AgentSolverVerifyTimeout       time.Duration
	WebhookURL                     string   `json:"-" yaml:"-"`
	BarkURL                        string   `json:"-" yaml:"-"`
	BarkDeviceKeys                 []string `json:"-" yaml:"-"`
	BarkProxyURL                   string   `json:"-" yaml:"-"`
	BarkGroup                      string
	BarkSound                      string
	BarkEncryptionKey              string `json:"-" yaml:"-"`
	BarkEncryptionIV               string `json:"-" yaml:"-"`
	BarkAllowedHTTPSHosts          []string
	BarkAllowedInternalHosts       []string
	AlertmanagerURL                string `json:"-" yaml:"-"`
	AlertmanagerMinSeverity        string
	AlertmanagerIncludePosture     bool
	PublicURL                      string
	APIToken                       string `json:"-" yaml:"-"`
	RequireAPIToken                bool
	OIDCIssuer                     string
	OIDCClientID                   string
	OIDCClientSecret               string `json:"-" yaml:"-"`
	OIDCScopes                     []string
	OIDCAllowedGroups              []string
	OIDCProxyClientIDs             []string
	OIDCAutoLogin                  bool
	AllowedOrigins                 []string
	TrustedClientIPHeader          string
	TrustedProxyCIDRs              []string
	MaxBodyBytes                   int64
	RequestsPerMinute              int
	RequestBurst                   int
	DataDir                        string
	IncludeNamespaces              []string
	ExcludeNamespaces              []string
	LabelSelector                  string
	ResourceKinds                  []string
	ResourceNames                  []string
	Analyzers                      []string
	ScanConcurrency                int
	ScanTimeout                    time.Duration
	HistoryDir                     string
	ClusterTimeZone                string
	CacheDir                       string
	CacheEncryptionKey             string `json:"-" yaml:"-"`
	CacheTTL                       time.Duration
	CacheMaxEntries                int
	CacheMaxValueBytes             int
	DatabaseURL                    string `json:"-" yaml:"-"`
	PlaybookEnabled                bool
	PlaybookLearningMode           string
	PlaybookMinConfidence          float64
	PlaybookAllowedActions         []string
	PlaybookAllowedNamespaces      []string
	PlaybookAllowedKinds           []string
	PlaybookMaxSourceBytes         int
	PlaybookMaxStepCount           int
	PlaybookMaxTotalTextBytes      int
}

func (c Config) String() string {
	return fmt.Sprintf("%+v", c.redactedForLog())
}

func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.redactedForLog())
}

func (c Config) MarshalYAML() (interface{}, error) {
	return c.redactedForLog(), nil
}

func (c Config) Format(state fmt.State, verb rune) {
	format := "%"
	for _, flag := range []rune{'#', '+', '-', ' ', '0'} {
		if state.Flag(int(flag)) {
			format += string(flag)
		}
	}
	if width, ok := state.Width(); ok {
		format += strconv.Itoa(width)
	}
	if precision, ok := state.Precision(); ok {
		format += "." + strconv.Itoa(precision)
	}
	format += string(verb)
	_, _ = fmt.Fprintf(state, format, c.redactedForLog())
}

func (c Config) redactedForLog() any {
	type printableConfig Config
	redacted := printableConfig(c)
	redactString(&redacted.DatabaseURL)
	redactString(&redacted.OpenAIAPIKey)
	redactString(&redacted.OpenAIProxyURL)
	redactString(&redacted.APIToken)
	redactString(&redacted.OIDCClientSecret)
	redactString(&redacted.WebhookURL)
	redactString(&redacted.BarkURL)
	redacted.BarkDeviceKeys = redactStringSlice(c.BarkDeviceKeys)
	redactString(&redacted.BarkProxyURL)
	redactString(&redacted.BarkEncryptionKey)
	redactString(&redacted.BarkEncryptionIV)
	redactString(&redacted.AgentSolverEgressProxyURL)
	redactString(&redacted.AgentSolverGitOpsToken)
	redactString(&redacted.GitHubAppPrivateKey)
	redactString(&redacted.AlertmanagerWebhookSecret)
	redactString(&redacted.AlertmanagerURL)
	redactString(&redacted.CacheEncryptionKey)
	redacted.OpenAIHeaders = redactHeaderValues(c.OpenAIHeaders)
	return redacted
}

func LoadConfig() *Config {
	return LoadConfigArgs(os.Args[1:])
}

// LoadConfigArgs parses runtime flags using an invocation-local FlagSet. The
// application has several command surfaces, so package-global flag variables
// would leak state between tests and make subcommand dispatch order-sensitive.
func LoadConfigArgs(args []string) *Config {
	cfg := &Config{}
	allowedOrigins := getEnv("SRE_ALLOWED_ORIGINS", "")
	trustedProxyCIDRs := getEnv("SRE_TRUSTED_PROXY_CIDRS", "")
	includeNamespaces := getEnv("SRE_INCLUDE_NAMESPACES", "")
	excludeNamespaces := getEnv("SRE_EXCLUDE_NAMESPACES", "")
	resourceKinds := getEnv("SRE_RESOURCE_KINDS", "")
	resourceNames := getEnv("SRE_RESOURCE_NAMES", "")
	analyzers := getEnv("SRE_ANALYZERS", "")
	openaiEndpointAllowlist := getEnv("OPENAI_ENDPOINT_ALLOWLIST", "")
	playbookAllowedActions := getEnv("SRE_PLAYBOOK_ALLOWED_ACTIONS", "")
	playbookAllowedNamespaces := getEnv("SRE_PLAYBOOK_ALLOWED_NAMESPACES", "")
	playbookAllowedKinds := getEnv("SRE_PLAYBOOK_ALLOWED_KINDS", "")
	_, playbookEnabledEnvSet := os.LookupEnv("SRE_PLAYBOOK_ENABLED")
	openaiHeaders := splitCSV(getEnv("OPENAI_CUSTOM_HEADERS", ""))
	headersFlagSet := false
	oidcScopes := getEnv("SRE_OIDC_SCOPES", "openid,email,profile")
	oidcAllowedGroups := getEnv("SRE_OIDC_ALLOWED_GROUPS", "")
	oidcProxyClientIDs := getEnv("SRE_OIDC_PROXY_CLIENT_IDS", "")
	agentSolverAllowedEgressHosts := getEnv("SRE_AGENT_SOLVER_ALLOWED_EGRESS_HOSTS", "")
	agentSolverDenyPaths := getEnv("SRE_AGENT_SOLVER_DENY_PATHS", "")
	agentSolverAutoPRCategories := getEnv("SRE_AGENT_SOLVER_AUTO_PR_CATEGORIES", "")
	agentSolverAutoPRAutoMergeCats := getEnv("SRE_AGENT_SOLVER_AUTO_PR_AUTO_MERGE_CATEGORIES", DefaultAgentSolverAutoPRAutoMergeCats)
	barkDeviceKeys := getEnv("SRE_BARK_DEVICE_KEYS", getEnv("BARK_DEVICE_KEYS", ""))
	barkAllowedHTTPSHosts := getEnv("SRE_BARK_ALLOWED_HTTPS_HOSTS", DefaultBarkAllowedHTTPSHosts)
	barkAllowedInternalHosts := getEnv("SRE_BARK_ALLOWED_INTERNAL_HOSTS", DefaultBarkAllowedInternalHosts)

	flags := flag.NewFlagSet("sre-agent", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&cfg.Kubeconfig, "kubeconfig", getEnv("KUBECONFIG", ""), "Path to kubeconfig file (empty for in-cluster)")
	flags.IntVar(&cfg.Port, "port", getEnvInt("PORT", 8080), "HTTP server listen port")
	flags.IntVar(&cfg.GRPCPort, "grpc-port", getEnvInt("SRE_GRPC_PORT", 0), "Authenticated gRPC compatibility server port (0 disables)")
	flags.StringVar(&cfg.GRPCTLSCertFile, "grpc-tls-cert-file", getEnv("SRE_GRPC_TLS_CERT_FILE", ""), "PEM certificate file for optional gRPC TLS")
	flags.StringVar(&cfg.GRPCTLSKeyFile, "grpc-tls-key-file", getEnv("SRE_GRPC_TLS_KEY_FILE", ""), "PEM private key file for optional gRPC TLS")
	flags.StringVar(&cfg.GRPCTLSClientCAFile, "grpc-tls-client-ca-file", getEnv("SRE_GRPC_TLS_CLIENT_CA_FILE", ""), "PEM client CA file to require verified gRPC mTLS clients")
	flags.BoolVar(&cfg.GRPCReflection, "grpc-reflection", getEnvBool("SRE_GRPC_REFLECTION", false), "Enable authenticated gRPC server reflection")
	flags.DurationVar(&cfg.ScanInterval, "scan-interval", getEnvDuration("SCAN_INTERVAL", 2*time.Minute), "Interval between automatic cluster scans")
	flags.DurationVar(&cfg.ScanJitter, "scan-jitter", getEnvDuration("SRE_SCAN_JITTER", 0), "Maximum random delay added between automatic scans")
	flags.BoolVar(&cfg.EventDrivenScanning, "event-driven-scanning", getEnvBool("SRE_EVENT_DRIVEN_SCANNING", true), "Trigger targeted scans from Kubernetes Pod and Event changes")
	cfg.EventQueueCapacity = getEnvInt("SRE_EVENT_QUEUE_CAPACITY", scheduler.DefaultTriggerQueueCapacity)
	flags.IntVar(&cfg.EventQueueCapacity, "event-queue-capacity", cfg.EventQueueCapacity, "Maximum distinct Kubernetes event triggers queued in memory")
	cfg.EventDebounce = getEnvDuration("SRE_EVENT_DEBOUNCE", scheduler.DefaultTriggerDebounce)
	flags.DurationVar(&cfg.EventDebounce, "event-debounce", cfg.EventDebounce, "Debounce window for Kubernetes event-triggered scans")
	flags.BoolVar(&cfg.LeaderElection, "leader-election", getEnvBool("SRE_LEADER_ELECTION", false), "Use a Kubernetes Lease so only one replica scans at a time")
	flags.StringVar(&cfg.LeaderElectionNamespace, "leader-election-namespace", getEnv("SRE_LEADER_ELECTION_NAMESPACE", ""), "Namespace for the scan leader-election Lease")
	flags.StringVar(&cfg.LeaderElectionID, "leader-election-id", getEnv("SRE_LEADER_ELECTION_ID", "sre-agent"), "Name of the scan leader-election Lease")
	flags.StringVar(&cfg.LeaderElectionIdentity, "leader-election-identity", getEnv("SRE_LEADER_ELECTION_IDENTITY", ""), "Unique identity used for scan leader election (defaults to hostname)")
	flags.BoolVar(&cfg.EnableAWSEKS, "enable-aws-eks", getEnvBool("SRE_ENABLE_AWS_EKS", false), "Enable the read-only AWS/EKS health integration")
	flags.StringVar(&cfg.AWSRegion, "aws-region", getEnv("AWS_REGION", getEnv("AWS_DEFAULT_REGION", "")), "AWS region for the optional EKS integration")
	flags.StringVar(&cfg.EKSClusterName, "eks-cluster-name", getEnv("SRE_EKS_CLUSTER_NAME", ""), "Explicit EKS cluster name (otherwise derive it from kubeconfig)")
	flags.StringVar(&cfg.Namespace, "namespace", getEnv("NAMESPACE", ""), "Namespace to scan (empty for all namespaces)")
	flags.StringVar(&cfg.OpenAIProvider, "openai-provider", getEnv("OPENAI_PROVIDER", "claude"), "Triage provider: claude, codex, deepseek, harness, rule-based")
	flags.StringVar(&cfg.OpenAIMode, "openai-mode", getEnv("OPENAI_MODE", ""), "Triage provider mode, such as remote, local, rule, noop, or aws")
	flags.StringVar(&cfg.OpenAIWireAPI, "openai-wire-api", getEnv("OPENAI_WIRE_API", ""), "Triage provider wire API: chat or responses")
	flags.StringVar(&cfg.OpenAIReasoningEffort, "openai-reasoning-effort", getEnv("OPENAI_REASONING_EFFORT", ""), "Reasoning effort for the responses wire API: none, minimal, low, medium, high, xhigh, or max")
	flags.StringVar(&cfg.OpenAIAPIKey, "openai-api-key", getEnv("OPENAI_API_KEY", ""), "API key for triage provider")
	flags.StringVar(&cfg.OpenAIModel, "openai-model", getEnv("OPENAI_MODEL", ""), "Model override (e.g. claude-3-7-sonnet, gpt-4o, deepseek-chat)")
	flags.StringVar(&cfg.OpenAIAPIEndpoint, "openai-api-endpoint", getEnv("OPENAI_API_ENDPOINT", ""), "API endpoint override for triage provider")
	flags.StringVar(&openaiEndpointAllowlist, "openai-endpoint-allowlist", openaiEndpointAllowlist, "Comma-separated provider endpoint origins or paths explicitly allowed for outbound requests")
	flags.StringVar(&cfg.OpenAIOrganization, "openai-organization", getEnv("OPENAI_ORGANIZATION", ""), "Optional provider organization or tenant identifier")
	flags.StringVar(&cfg.OpenAIProxyURL, "openai-proxy-url", getEnv("OPENAI_PROXY_URL", ""), "Optional provider HTTP proxy URL")
	appendHeaders := func(value string) error {
		if !headersFlagSet {
			openaiHeaders = nil
			headersFlagSet = true
		}
		openaiHeaders = append(openaiHeaders, splitCSV(value)...)
		return nil
	}
	flags.Func("openai-headers", "Custom provider request headers in key:value form; repeat or comma-separate values", appendHeaders)
	flags.Func("custom-headers", "Alias for --openai-headers", appendHeaders)
	flags.StringVar(&cfg.HarnessCommand, "harness-command", getEnv("HARNESS_COMMAND", ""), "Command path for agent harness CLI")
	cfg.AgentSolverEnabled = getEnvBool("SRE_AGENT_SOLVER_ENABLED", false)
	flags.BoolVar(&cfg.AgentSolverEnabled, "agent-solver-enabled", cfg.AgentSolverEnabled, "Enable sandboxed AI agent harness (codex/agy) for solution creation and approval-gated execution")
	flags.StringVar(&cfg.AgentSolverHarness, "agent-solver-harness", getEnv("SRE_AGENT_SOLVER_HARNESS", DefaultAgentSolverHarness), "Default AI agent harness CLI: codex (default) or agy")
	flags.StringVar(&cfg.AgentSolverMode, "agent-solver-mode", getEnv("SRE_AGENT_SOLVER_MODE", DefaultAgentSolverMode), "AI agent sandbox execution mode: k8s-job or local")
	flags.StringVar(&cfg.AgentSolverRuntimeClass, "agent-solver-runtime-class", getEnv("SRE_AGENT_SOLVER_RUNTIME_CLASS", DefaultAgentSolverRuntimeClass), "Kubernetes RuntimeClassName for sandboxed agent Jobs (e.g. gvisor, kata, or empty for hardened pod)")
	flags.StringVar(&cfg.AgentSolverImage, "agent-solver-image", getEnv("SRE_AGENT_SOLVER_IMAGE", DefaultAgentSolverImage), "Container image containing codex/agy CLI and kubectl/git for sandboxed agent Jobs")
	flags.StringVar(&cfg.AgentSolverNamespace, "agent-solver-namespace", getEnv("SRE_AGENT_SOLVER_NAMESPACE", DefaultAgentSolverNamespace), "Kubernetes namespace where ephemeral agent solver Jobs run")
	flags.StringVar(&cfg.AgentSolverPlanSA, "agent-solver-plan-sa", getEnv("SRE_AGENT_SOLVER_PLAN_SA", DefaultAgentSolverPlanSA), "Read-only ServiceAccount for Phase 1 agent solution creation Jobs")
	flags.StringVar(&cfg.AgentSolverApplySA, "agent-solver-apply-sa", getEnv("SRE_AGENT_SOLVER_APPLY_SA", DefaultAgentSolverApplySA), "Execution ServiceAccount for Phase 2 human-approved remediation Jobs")
	flags.StringVar(&cfg.AgentSolverOpenAISecret, "agent-solver-openai-secret", getEnv("SRE_AGENT_SOLVER_OPENAI_SECRET", DefaultAgentSolverOpenAISecret), "Kubernetes Secret containing OPENAI_API_KEY for agent solver Jobs")
	flags.StringVar(&cfg.AgentSolverGitOpsRepo, "agent-solver-gitops-repo", getEnv("SRE_AGENT_SOLVER_GITOPS_REPO", ""), "Optional GitOps repository URL for agent-generated PRs/patches")
	flags.StringVar(&cfg.AgentSolverGitOpsSecret, "agent-solver-gitops-secret", getEnv("SRE_AGENT_SOLVER_GITOPS_SECRET", ""), "Optional Kubernetes Secret containing GITOPS_TOKEN mounted only in approved apply Jobs")
	cfg.AgentSolverTimeout = getEnvDuration("SRE_AGENT_SOLVER_TIMEOUT", DefaultAgentSolverTimeout)
	flags.DurationVar(&cfg.AgentSolverTimeout, "agent-solver-timeout", cfg.AgentSolverTimeout, "Maximum runtime per sandboxed AI agent Job")
	flags.StringVar(&cfg.AgentSolverCodexBin, "agent-solver-codex-bin", getEnv("SRE_AGENT_SOLVER_CODEX_BIN", DefaultAgentSolverCodexBin), "Codex CLI binary name or path")
	flags.StringVar(&cfg.AgentSolverAgyBin, "agent-solver-agy-bin", getEnv("SRE_AGENT_SOLVER_AGY_BIN", DefaultAgentSolverAgyBin), "agy CLI binary name or path")
	cfg.AgentSolverAutoInvestigate = getEnvBool("SRE_AGENT_SOLVER_AUTO_INVESTIGATE", true)
	flags.BoolVar(&cfg.AgentSolverAutoInvestigate, "agent-solver-auto-investigate", cfg.AgentSolverAutoInvestigate, "Automatically run Phase 1 sandboxed AI investigation on qualifying findings before notifying")
	cfg.AgentSolverAutoMinOccurrences = getEnvInt("SRE_AGENT_SOLVER_AUTO_MIN_OCCURRENCES", DefaultAgentSolverAutoMinOccurrences)
	flags.IntVar(&cfg.AgentSolverAutoMinOccurrences, "agent-solver-auto-min-occurrences", cfg.AgentSolverAutoMinOccurrences, "Minimum finding occurrences before automatic Phase 1 AI investigation")
	cfg.AgentSolverAutoMinAge = getEnvDuration("SRE_AGENT_SOLVER_AUTO_MIN_AGE", DefaultAgentSolverAutoMinAge)
	flags.DurationVar(&cfg.AgentSolverAutoMinAge, "agent-solver-auto-min-age", cfg.AgentSolverAutoMinAge, "Minimum finding age before automatic Phase 1 AI investigation")
	cfg.AgentSolverAutoMaxConcurrent = getEnvInt("SRE_AGENT_SOLVER_AUTO_MAX_CONCURRENT", DefaultAgentSolverAutoMaxConcurrent)
	flags.IntVar(&cfg.AgentSolverAutoMaxConcurrent, "agent-solver-auto-max-concurrent", cfg.AgentSolverAutoMaxConcurrent, "Maximum concurrent automatic Phase 1 AI investigations")
	cfg.AgentSolverAutoCooldown = getEnvDuration("SRE_AGENT_SOLVER_AUTO_COOLDOWN", DefaultAgentSolverAutoCooldown)
	flags.DurationVar(&cfg.AgentSolverAutoCooldown, "agent-solver-auto-cooldown", cfg.AgentSolverAutoCooldown, "Cooldown window between automatic Phase 1 AI investigations for the same target")
	flags.StringVar(&cfg.AgentSolverRuntimeFallback, "agent-solver-runtime-fallback", getEnv("SRE_AGENT_SOLVER_RUNTIME_FALLBACK", DefaultAgentSolverRuntimeFallback), "Fallback Kubernetes RuntimeClassName when primary runtime is unavailable (set 'strict' to disable fallback)")
	cfg.AgentSolverProxyEnabled = getEnvBool("SRE_AGENT_SOLVER_PROXY_ENABLED", true)
	flags.BoolVar(&cfg.AgentSolverProxyEnabled, "agent-solver-proxy-enabled", cfg.AgentSolverProxyEnabled, "Enable guardrail HTTP/kube-apiserver proxy sidecar for sandboxed agent Jobs")
	flags.StringVar(&cfg.AgentSolverProxyImage, "agent-solver-proxy-image", getEnv("SRE_AGENT_SOLVER_PROXY_IMAGE", ""), "Container image for the sandbox guardrail proxy sidecar (defaults to sre-agent image)")
	flags.StringVar(&cfg.AgentSolverEgressProxyURL, "agent-solver-egress-proxy-url", getEnv("SRE_AGENT_SOLVER_EGRESS_PROXY_URL", ""), "Optional outbound HTTP/HTTPS proxy URL for sandboxed agent Jobs")
	flags.StringVar(&agentSolverAllowedEgressHosts, "agent-solver-allowed-egress-hosts", agentSolverAllowedEgressHosts, "Comma-separated outbound host allowlist for sandboxed agent Jobs")
	flags.StringVar(&cfg.AgentSolverGitOpsBaseBranch, "agent-solver-gitops-base-branch", getEnv("SRE_AGENT_SOLVER_GITOPS_BASE_BRANCH", DefaultAgentSolverGitOpsBaseBranch), "Base branch for GitOps PR workflows")
	flags.StringVar(&cfg.AgentSolverGitOpsBranchPrefix, "agent-solver-gitops-branch-prefix", getEnv("SRE_AGENT_SOLVER_GITOPS_BRANCH_PREFIX", DefaultAgentSolverGitOpsBranchPrefix), "Branch name prefix for GitOps remediation PRs")
	cfg.AgentSolverGitOpsToken = getEnv("SRE_AGENT_SOLVER_GITOPS_TOKEN", "")
	flags.StringVar(&cfg.AgentSolverGitOpsToken, "agent-solver-gitops-token", cfg.AgentSolverGitOpsToken, "GitOps token for approved PR creation")
	flags.StringVar(&cfg.AgentSolverReposJSON, "agent-solver-repos-json", getEnv("SRE_AGENT_SOLVER_REPOS_JSON", ""), "JSON array of allowlisted Git repositories and namespace/image routing rules for agent PRs")
	flags.StringVar(&agentSolverDenyPaths, "agent-solver-deny-paths", agentSolverDenyPaths, "Comma-separated repository path glob patterns forbidden in autonomous PRs")
	cfg.AgentSolverAutoPREnabled = getEnvBoolFailClosed("SRE_AGENT_SOLVER_AUTO_PR_ENABLED", false)
	flags.BoolVar(&cfg.AgentSolverAutoPREnabled, "agent-solver-auto-pr-enabled", cfg.AgentSolverAutoPREnabled, "Automatically open GitHub PRs in read-only PhasePR mode for qualifying GitOpsPR diagnoses")
	cfg.AgentSolverAutoPRDraft = getEnvBool("SRE_AGENT_SOLVER_AUTO_PR_DRAFT", true)
	flags.BoolVar(&cfg.AgentSolverAutoPRDraft, "agent-solver-auto-pr-draft", cfg.AgentSolverAutoPRDraft, "Open autonomous GitHub PRs as Draft PRs by default")
	cfg.AgentSolverAutoPRMinConfidence = getEnvFloat("SRE_AGENT_SOLVER_AUTO_PR_MIN_CONFIDENCE", DefaultAgentSolverAutoPRMinConfidence)
	flags.Float64Var(&cfg.AgentSolverAutoPRMinConfidence, "agent-solver-auto-pr-min-confidence", cfg.AgentSolverAutoPRMinConfidence, "Minimum confidence score required before opening an autonomous PR")
	cfg.AgentSolverAutoPRMaxOpen = getEnvInt("SRE_AGENT_SOLVER_AUTO_PR_MAX_OPEN", DefaultAgentSolverAutoPRMaxOpen)
	flags.IntVar(&cfg.AgentSolverAutoPRMaxOpen, "agent-solver-auto-pr-max-open", cfg.AgentSolverAutoPRMaxOpen, "Maximum concurrent open sre-fix/* PRs allowed per repository")
	flags.StringVar(&agentSolverAutoPRCategories, "agent-solver-auto-pr-categories", agentSolverAutoPRCategories, "Comma-separated issue categories eligible for autonomous PR opening")
	cfg.AgentSolverAutoPRCloseResolved = getEnvBool("SRE_AGENT_SOLVER_AUTO_PR_CLOSE_RESOLVED", true)
	flags.BoolVar(&cfg.AgentSolverAutoPRCloseResolved, "agent-solver-auto-pr-close-resolved", cfg.AgentSolverAutoPRCloseResolved, "Automatically comment on and close obsolete open sre-fix/* PRs when issues resolve")
	cfg.AgentSolverAutoPRAutoMerge = getEnvBoolFailClosed("SRE_AGENT_SOLVER_AUTO_PR_AUTO_MERGE", false)
	flags.BoolVar(&cfg.AgentSolverAutoPRAutoMerge, "agent-solver-auto-pr-auto-merge", cfg.AgentSolverAutoPRAutoMerge, "Enable GitHub auto-merge (requiring CI) for allowlisted low-risk autonomous PR categories")
	flags.StringVar(&agentSolverAutoPRAutoMergeCats, "agent-solver-auto-pr-auto-merge-categories", agentSolverAutoPRAutoMergeCats, "Comma-separated low-risk issue categories eligible for GitHub auto-merge when enabled")
	flags.StringVar(&cfg.AgentSolverPrometheusURL, "agent-solver-prometheus-url", getEnv("SRE_AGENT_SOLVER_PROMETHEUS_URL", ""), "Read-only Prometheus base URL exposed to sandboxed agents via guardrail-proxy")
	flags.StringVar(&cfg.AgentSolverAlertmanagerURL, "agent-solver-alertmanager-url", getEnv("SRE_AGENT_SOLVER_ALERTMANAGER_URL", ""), "Read-only Alertmanager base URL exposed to sandboxed agents via guardrail-proxy (defaults to SRE_ALERTMANAGER_URL)")
	cfg.GitHubAppID = getEnv("SRE_GITHUB_APP_ID", "")
	flags.StringVar(&cfg.GitHubAppID, "github-app-id", cfg.GitHubAppID, "Optional GitHub App ID for short-lived installation token minting")
	cfg.GitHubAppInstallationID = getEnv("SRE_GITHUB_APP_INSTALLATION_ID", "")
	flags.StringVar(&cfg.GitHubAppInstallationID, "github-app-installation-id", cfg.GitHubAppInstallationID, "Optional GitHub App installation ID for short-lived token minting")
	cfg.GitHubAppPrivateKey = getEnv("SRE_GITHUB_APP_PRIVATE_KEY", "")
	flags.StringVar(&cfg.GitHubAppPrivateKey, "github-app-private-key", cfg.GitHubAppPrivateKey, "Optional PEM-encoded RSA private key for GitHub App token minting")
	cfg.AlertmanagerWebhookSecret = getEnv("SRE_ALERTMANAGER_WEBHOOK_SECRET", "")
	flags.StringVar(&cfg.AlertmanagerWebhookSecret, "alertmanager-webhook-secret", cfg.AlertmanagerWebhookSecret, "Optional shared secret required on POST /api/webhooks/alertmanager")
	cfg.AgentSolverVerifyTimeout = getEnvDuration("SRE_AGENT_SOLVER_VERIFY_TIMEOUT", DefaultAgentSolverVerifyTimeout)
	flags.DurationVar(&cfg.AgentSolverVerifyTimeout, "agent-solver-verify-timeout", cfg.AgentSolverVerifyTimeout, "Timeout for post-apply live verification checks")
	flags.StringVar(&cfg.WebhookURL, "webhook-url", getEnv("WEBHOOK_URL", ""), "Webhook URL for notifications (Slack/Discord)")
	flags.StringVar(&cfg.BarkURL, "bark-url", getEnv("SRE_BARK_URL", getEnv("BARK_URL", "")), "Bark push server URL or device endpoint URL (comma-separated supported)")
	flags.StringVar(&barkDeviceKeys, "bark-device-keys", barkDeviceKeys, "Comma-separated Bark device keys when Bark URL is a server base URL")
	flags.StringVar(&cfg.BarkProxyURL, "bark-proxy-url", getEnv("SRE_BARK_PROXY_URL", ""), "Optional outbound HTTP/HTTPS proxy URL for Bark delivery")
	flags.StringVar(&cfg.BarkGroup, "bark-group", getEnv("SRE_BARK_GROUP", DefaultBarkGroup), "Notification group name for Bark push alerts")
	flags.StringVar(&cfg.BarkSound, "bark-sound", getEnv("SRE_BARK_SOUND", DefaultBarkSound), "Notification sound name for Bark push alerts")
	cfg.BarkEncryptionKey = getEnv("SRE_BARK_ENCRYPTION_KEY", "")
	flags.StringVar(&cfg.BarkEncryptionKey, "bark-encryption-key", cfg.BarkEncryptionKey, "Optional 16/24/32-byte AES key for Bark payload encryption")
	cfg.BarkEncryptionIV = getEnv("SRE_BARK_ENCRYPTION_IV", "")
	flags.StringVar(&cfg.BarkEncryptionIV, "bark-encryption-iv", cfg.BarkEncryptionIV, "Optional 16-byte IV for Bark AES-CBC payload encryption")
	flags.StringVar(&barkAllowedHTTPSHosts, "bark-allowed-https-hosts", barkAllowedHTTPSHosts, "Comma-separated allowed public HTTPS Bark server hostnames")
	flags.StringVar(&barkAllowedInternalHosts, "bark-allowed-internal-hosts", barkAllowedInternalHosts, "Comma-separated allowed cluster-internal Bark service hostnames")
	flags.StringVar(&cfg.AlertmanagerURL, "alertmanager-url", getEnv("SRE_ALERTMANAGER_URL", ""), "Alertmanager base URL for folded serious issue alerts")
	flags.StringVar(&cfg.AlertmanagerMinSeverity, "alertmanager-min-severity", getEnv("SRE_ALERTMANAGER_MIN_SEVERITY", "HIGH"), "Minimum issue severity forwarded to Alertmanager (CRITICAL, HIGH, MEDIUM, LOW)")
	cfg.AlertmanagerIncludePosture = getEnvBoolFailClosed("SRE_ALERTMANAGER_INCLUDE_POSTURE", false)
	flags.BoolVar(&cfg.AlertmanagerIncludePosture, "alertmanager-include-posture", cfg.AlertmanagerIncludePosture, "Include passive security/hygiene posture findings in Alertmanager forwarding")
	flags.StringVar(&cfg.PublicURL, "public-url", getEnv("PUBLIC_URL", "https://sre.kubebee.com"), "Public URL for web dashboard")
	cfg.APIToken = getEnv("SRE_API_TOKEN", "")
	flags.StringVar(&cfg.APIToken, "api-token", cfg.APIToken, "API token for authenticated API requests")
	cfg.RequireAPIToken = getEnvBool("SRE_REQUIRE_API_TOKEN", false)
	flags.BoolVar(&cfg.RequireAPIToken, "require-api-token", cfg.RequireAPIToken, "Require a nonblank API token before starting the HTTP server")
	cfg.OIDCIssuer = getEnv("SRE_OIDC_ISSUER", "")
	flags.StringVar(&cfg.OIDCIssuer, "oidc-issuer", cfg.OIDCIssuer, "OIDC issuer URL for SSO authentication")
	cfg.OIDCClientID = getEnv("SRE_OIDC_CLIENT_ID", "")
	flags.StringVar(&cfg.OIDCClientID, "oidc-client-id", cfg.OIDCClientID, "OIDC client ID for SSO authentication")
	cfg.OIDCClientSecret = getEnv("SRE_OIDC_CLIENT_SECRET", "")
	flags.StringVar(&cfg.OIDCClientSecret, "oidc-client-secret", cfg.OIDCClientSecret, "OIDC client secret for SSO authentication")
	flags.StringVar(&oidcScopes, "oidc-scopes", oidcScopes, "Comma-separated OIDC scopes to request")
	flags.StringVar(&oidcAllowedGroups, "oidc-allowed-groups", oidcAllowedGroups, "Comma-separated group names allowed to access via OIDC")
	flags.StringVar(&oidcProxyClientIDs, "oidc-proxy-client-ids", oidcProxyClientIDs, "Comma-separated trusted OIDC proxy client IDs (e.g. oauth2-proxy) accepted via X-Auth-Request-Access-Token")
	cfg.OIDCAutoLogin = getEnvBool("SRE_OIDC_AUTO_LOGIN", false)
	flags.BoolVar(&cfg.OIDCAutoLogin, "oidc-auto-login", cfg.OIDCAutoLogin, "Automatically redirect unauthenticated browser sessions to /auth/login when OIDC SSO is enabled")
	flags.StringVar(&allowedOrigins, "allowed-origins", allowedOrigins, "Comma-separated browser origins allowed to call the HTTP API")
	cfg.TrustedClientIPHeader = getEnv("SRE_TRUSTED_CLIENT_IP_HEADER", "")
	flags.StringVar(&cfg.TrustedClientIPHeader, "trusted-client-ip-header", cfg.TrustedClientIPHeader, "HTTP header overwritten by a trusted ingress with the client address")
	flags.StringVar(&trustedProxyCIDRs, "trusted-proxy-cidrs", trustedProxyCIDRs, "Comma-separated CIDRs for trusted ingress proxy peers")

	cfg.MaxBodyBytes = getEnvInt64("SRE_MAX_BODY_BYTES", DefaultMaxBodyBytes)
	flags.Int64Var(&cfg.MaxBodyBytes, "max-body-bytes", cfg.MaxBodyBytes, "Maximum HTTP request body size")
	cfg.RequestsPerMinute = getEnvInt("SRE_REQUESTS_PER_MINUTE", DefaultRequestsPerMinute)
	flags.IntVar(&cfg.RequestsPerMinute, "requests-per-minute", cfg.RequestsPerMinute, "Maximum requests per client per minute")
	cfg.RequestBurst = getEnvInt("SRE_REQUEST_BURST", DefaultRequestBurst)
	flags.IntVar(&cfg.RequestBurst, "request-burst", cfg.RequestBurst, "Maximum immediate request burst per client")
	cfg.DataDir = getEnv("SRE_DATA_DIR", "")
	flags.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Directory for durable proposal and audit state")
	flags.StringVar(&includeNamespaces, "include-namespaces", includeNamespaces, "Comma-separated namespaces included in scans")
	flags.StringVar(&excludeNamespaces, "exclude-namespaces", excludeNamespaces, "Comma-separated namespaces excluded from scans")
	flags.StringVar(&cfg.LabelSelector, "label-selector", getEnv("SRE_LABEL_SELECTOR", ""), "Kubernetes label selector for scans")
	resourceKindsValue := getEnv("SRE_RESOURCE_KINDS", "")
	flags.StringVar(&resourceKinds, "resource-kinds", resourceKindsValue, "Comma-separated resource kinds included in scans")
	resourceNamesValue := getEnv("SRE_RESOURCE_NAMES", "")
	flags.StringVar(&resourceNames, "resource-names", resourceNamesValue, "Comma-separated resource names included in scans")
	flags.StringVar(&analyzers, "analyzers", analyzers, "Comma-separated analyzer names enabled for scans")
	cfg.ScanConcurrency = getEnvInt("SRE_SCAN_CONCURRENCY", scanplan.DefaultConcurrency)
	flags.IntVar(&cfg.ScanConcurrency, "scan-concurrency", cfg.ScanConcurrency, "Maximum concurrent analyzers")
	cfg.ScanTimeout = getEnvDuration("SRE_SCAN_TIMEOUT", scanplan.DefaultScanTimeout)
	flags.DurationVar(&cfg.ScanTimeout, "scan-timeout", cfg.ScanTimeout, "Maximum duration for one scan")
	cfg.HistoryDir = getEnv("SRE_SCAN_HISTORY_DIR", "")
	flags.StringVar(&cfg.HistoryDir, "scan-history-dir", cfg.HistoryDir, "Directory for sanitized scan history")
	cfg.ClusterTimeZone = strings.TrimSpace(getEnv("SRE_CLUSTER_TIMEZONE", ""))
	flags.StringVar(&cfg.ClusterTimeZone, "cluster-timezone", cfg.ClusterTimeZone, "Default IANA time zone for CronJobs without spec.timeZone")
	cfg.CacheDir = getEnv("SRE_CACHE_DIR", "")
	flags.StringVar(&cfg.CacheDir, "cache-dir", cfg.CacheDir, "Directory for the opt-in encrypted provider-result cache")
	cfg.CacheEncryptionKey = getEnv("SRE_CACHE_ENCRYPTION_KEY", "")
	cfg.CacheTTL = getEnvDuration("SRE_CACHE_TTL", DefaultCacheTTL)
	flags.DurationVar(&cfg.CacheTTL, "cache-ttl", cfg.CacheTTL, "TTL for opt-in provider-result cache entries")
	cfg.CacheMaxEntries = getEnvInt("SRE_CACHE_MAX_ENTRIES", DefaultCacheMaxEntries)
	flags.IntVar(&cfg.CacheMaxEntries, "cache-max-entries", cfg.CacheMaxEntries, "Maximum opt-in provider-result cache entries")
	cfg.CacheMaxValueBytes = getEnvInt("SRE_CACHE_MAX_VALUE_BYTES", DefaultCacheMaxValueBytes)
	flags.IntVar(&cfg.CacheMaxValueBytes, "cache-max-value-bytes", cfg.CacheMaxValueBytes, "Maximum opt-in provider-result cache value size")
	cfg.DatabaseURL = getEnv("SRE_DATABASE_URL", "")
	flags.StringVar(&cfg.DatabaseURL, "database-url", cfg.DatabaseURL, "PostgreSQL database URL for the optional playbook catalog")
	cfg.PlaybookEnabled = getEnvBoolFailClosed("SRE_PLAYBOOK_ENABLED", strings.TrimSpace(cfg.DatabaseURL) != "")
	flags.BoolVar(&cfg.PlaybookEnabled, "playbook-enabled", cfg.PlaybookEnabled, "Enable the optional PostgreSQL-backed playbook catalog")
	cfg.PlaybookLearningMode = getEnv("SRE_PLAYBOOK_LEARNING_MODE", DefaultPlaybookLearningMode)
	flags.StringVar(&cfg.PlaybookLearningMode, "playbook-learning-mode", cfg.PlaybookLearningMode, "Playbook learning mode: AUTO_DRAFT, OBSERVE_ONLY, or DISABLED")
	cfg.PlaybookMinConfidence = getEnvFloat("SRE_PLAYBOOK_MIN_CONFIDENCE", DefaultPlaybookMinConfidence)
	flags.Float64Var(&cfg.PlaybookMinConfidence, "playbook-min-confidence", cfg.PlaybookMinConfidence, "Minimum confidence required for playbook policy decisions")
	flags.StringVar(&playbookAllowedActions, "playbook-allowed-actions", playbookAllowedActions, "Comma-separated playbook action allowlist")
	flags.StringVar(&playbookAllowedNamespaces, "playbook-allowed-namespaces", playbookAllowedNamespaces, "Comma-separated playbook namespace allowlist")
	flags.StringVar(&playbookAllowedKinds, "playbook-allowed-kinds", playbookAllowedKinds, "Comma-separated playbook resource-kind allowlist")
	cfg.PlaybookMaxSourceBytes = getEnvInt("SRE_PLAYBOOK_MAX_SOURCE_BYTES", getEnvInt("SRE_PLAYBOOK_MAX_SOURCES", DefaultPlaybookMaxSourceBytes))
	flags.IntVar(&cfg.PlaybookMaxSourceBytes, "playbook-max-source-bytes", cfg.PlaybookMaxSourceBytes, "Maximum bytes per playbook source considered per operation")
	flags.IntVar(&cfg.PlaybookMaxSourceBytes, "playbook-max-sources", cfg.PlaybookMaxSourceBytes, "Deprecated alias for --playbook-max-source-bytes")
	cfg.PlaybookMaxStepCount = getEnvInt("SRE_PLAYBOOK_MAX_STEP_COUNT", getEnvInt("SRE_PLAYBOOK_MAX_STEPS", DefaultPlaybookMaxStepCount))
	flags.IntVar(&cfg.PlaybookMaxStepCount, "playbook-max-step-count", cfg.PlaybookMaxStepCount, "Maximum playbook steps considered per operation")
	flags.IntVar(&cfg.PlaybookMaxStepCount, "playbook-max-steps", cfg.PlaybookMaxStepCount, "Deprecated alias for --playbook-max-step-count")
	cfg.PlaybookMaxTotalTextBytes = getEnvInt("SRE_PLAYBOOK_MAX_TOTAL_TEXT_BYTES", DefaultPlaybookMaxTotalTextBytes)
	flags.IntVar(&cfg.PlaybookMaxTotalTextBytes, "playbook-max-total-text-bytes", cfg.PlaybookMaxTotalTextBytes, "Maximum total playbook text bytes considered per operation")

	_ = flags.Parse(args)
	playbookEnabledFlagSet := false
	flags.Visit(func(flag *flag.Flag) {
		if flag.Name == "playbook-enabled" {
			playbookEnabledFlagSet = true
		}
	})
	if !playbookEnabledEnvSet && !playbookEnabledFlagSet {
		cfg.PlaybookEnabled = strings.TrimSpace(cfg.DatabaseURL) != ""
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.RequestsPerMinute <= 0 {
		cfg.RequestsPerMinute = DefaultRequestsPerMinute
	}
	if cfg.RequestBurst <= 0 {
		cfg.RequestBurst = DefaultRequestBurst
	}
	cfg.OIDCScopes = splitCSV(oidcScopes)
	if len(cfg.OIDCScopes) == 0 && cfg.OIDCIssuer != "" {
		cfg.OIDCScopes = []string{"openid", "email", "profile"}
	}
	cfg.OIDCAllowedGroups = splitCSV(oidcAllowedGroups)
	cfg.OIDCProxyClientIDs = splitCSV(oidcProxyClientIDs)
	cfg.AllowedOrigins = splitCSV(allowedOrigins)
	cfg.TrustedProxyCIDRs = splitCSV(trustedProxyCIDRs)
	cfg.IncludeNamespaces = splitCSV(includeNamespaces)
	if len(cfg.IncludeNamespaces) == 0 && strings.TrimSpace(cfg.Namespace) != "" {
		cfg.IncludeNamespaces = []string{strings.TrimSpace(cfg.Namespace)}
	}
	cfg.ExcludeNamespaces = splitCSV(excludeNamespaces)
	cfg.ResourceKinds = splitCSV(resourceKinds)
	cfg.ResourceNames = splitCSV(resourceNames)
	cfg.Analyzers = splitCSV(analyzers)
	cfg.OpenAIEndpointAllowlist = splitCSV(openaiEndpointAllowlist)
	cfg.OpenAIReasoningEffort = normalizeReasoningEffort(cfg.OpenAIReasoningEffort)
	cfg.OpenAIHeaders = append([]string(nil), openaiHeaders...)
	cfg.AgentSolverAllowedEgressHosts = splitCSV(agentSolverAllowedEgressHosts)
	cfg.AgentSolverDenyPaths = splitCSV(agentSolverDenyPaths)
	cfg.AgentSolverAutoPRCategories = splitCSV(agentSolverAutoPRCategories)
	cfg.AgentSolverAutoPRAutoMergeCats = splitCSV(agentSolverAutoPRAutoMergeCats)
	if cfg.AgentSolverAutoPRMinConfidence <= 0 || cfg.AgentSolverAutoPRMinConfidence > 1 {
		cfg.AgentSolverAutoPRMinConfidence = DefaultAgentSolverAutoPRMinConfidence
	}
	if cfg.AgentSolverAutoPRMaxOpen <= 0 {
		cfg.AgentSolverAutoPRMaxOpen = DefaultAgentSolverAutoPRMaxOpen
	}
	if strings.TrimSpace(cfg.AgentSolverAlertmanagerURL) == "" {
		cfg.AgentSolverAlertmanagerURL = strings.TrimSpace(cfg.AlertmanagerURL)
	}
	cfg.BarkDeviceKeys = splitCSV(barkDeviceKeys)
	cfg.BarkAllowedHTTPSHosts = splitCSV(barkAllowedHTTPSHosts)
	cfg.BarkAllowedInternalHosts = splitCSV(barkAllowedInternalHosts)
	if cfg.AgentSolverTimeout <= 0 {
		cfg.AgentSolverTimeout = DefaultAgentSolverTimeout
	}
	if cfg.AgentSolverAutoMinOccurrences <= 0 {
		cfg.AgentSolverAutoMinOccurrences = DefaultAgentSolverAutoMinOccurrences
	}
	if cfg.AgentSolverAutoMinAge < 0 {
		cfg.AgentSolverAutoMinAge = DefaultAgentSolverAutoMinAge
	}
	if cfg.AgentSolverAutoMaxConcurrent <= 0 {
		cfg.AgentSolverAutoMaxConcurrent = DefaultAgentSolverAutoMaxConcurrent
	}
	if cfg.AgentSolverAutoCooldown < 0 {
		cfg.AgentSolverAutoCooldown = DefaultAgentSolverAutoCooldown
	}
	if strings.TrimSpace(cfg.AgentSolverRuntimeFallback) == "" {
		cfg.AgentSolverRuntimeFallback = DefaultAgentSolverRuntimeFallback
	}
	if strings.TrimSpace(cfg.AgentSolverGitOpsBaseBranch) == "" {
		cfg.AgentSolverGitOpsBaseBranch = DefaultAgentSolverGitOpsBaseBranch
	}
	if strings.TrimSpace(cfg.AgentSolverGitOpsBranchPrefix) == "" {
		cfg.AgentSolverGitOpsBranchPrefix = DefaultAgentSolverGitOpsBranchPrefix
	}
	if cfg.AgentSolverVerifyTimeout <= 0 {
		cfg.AgentSolverVerifyTimeout = DefaultAgentSolverVerifyTimeout
	}
	if strings.TrimSpace(cfg.BarkGroup) == "" {
		cfg.BarkGroup = DefaultBarkGroup
	}
	if strings.TrimSpace(cfg.BarkSound) == "" {
		cfg.BarkSound = DefaultBarkSound
	}
	cfg.PlaybookLearningMode = normalizePlaybookLearningMode(cfg.PlaybookLearningMode)
	cfg.PlaybookAllowedActions = splitCSV(playbookAllowedActions)
	cfg.PlaybookAllowedNamespaces = splitCSV(playbookAllowedNamespaces)
	cfg.PlaybookAllowedKinds = splitCSV(playbookAllowedKinds)
	if cfg.ScanConcurrency <= 0 {
		cfg.ScanConcurrency = scanplan.DefaultConcurrency
	}
	if cfg.ScanTimeout <= 0 {
		cfg.ScanTimeout = scanplan.DefaultScanTimeout
	}
	if cfg.EventQueueCapacity <= 0 {
		cfg.EventQueueCapacity = scheduler.DefaultTriggerQueueCapacity
	}
	if cfg.EventDebounce < 0 {
		cfg.EventDebounce = scheduler.DefaultTriggerDebounce
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultCacheTTL
	}
	if cfg.CacheMaxEntries <= 0 {
		cfg.CacheMaxEntries = DefaultCacheMaxEntries
	}
	if cfg.CacheMaxValueBytes <= 0 {
		cfg.CacheMaxValueBytes = DefaultCacheMaxValueBytes
	}
	if cfg.ScanJitter < 0 || cfg.ScanJitter >= cfg.ScanInterval {
		cfg.ScanJitter = 0
	}
	cfg.ClusterTimeZone = strings.TrimSpace(cfg.ClusterTimeZone)
	if strings.TrimSpace(cfg.LeaderElectionID) == "" {
		cfg.LeaderElectionID = "sre-agent"
	}
	return cfg
}

func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if c.PlaybookEnabled && strings.TrimSpace(c.DatabaseURL) == "" {
		return fmt.Errorf("playbook database URL is required when playbooks are enabled")
	}
	if !validPlaybookLearningMode(c.PlaybookLearningMode) {
		return fmt.Errorf("invalid playbook learning mode %q", c.PlaybookLearningMode)
	}
	if !finiteConfidence(c.PlaybookMinConfidence) {
		return fmt.Errorf("playbook confidence must be between 0 and 1")
	}
	if err := validatePlaybookPolicyList("playbook allowed actions", c.PlaybookAllowedActions); err != nil {
		return err
	}
	if err := validatePlaybookPolicyList("playbook allowed namespaces", c.PlaybookAllowedNamespaces); err != nil {
		return err
	}
	if err := validatePlaybookPolicyList("playbook allowed kinds", c.PlaybookAllowedKinds); err != nil {
		return err
	}
	if c.PlaybookMaxSourceBytes <= 0 || c.PlaybookMaxSourceBytes > MaxPlaybookSourceBytes {
		return fmt.Errorf("playbook source byte limit must be between 1 and %d", MaxPlaybookSourceBytes)
	}
	if c.PlaybookMaxStepCount <= 0 || c.PlaybookMaxStepCount > MaxPlaybookStepCount {
		return fmt.Errorf("playbook step count must be between 1 and %d", MaxPlaybookStepCount)
	}
	if c.PlaybookMaxTotalTextBytes <= 0 || c.PlaybookMaxTotalTextBytes > MaxPlaybookTotalTextBytes {
		return fmt.Errorf("playbook total text byte limit must be between 1 and %d", MaxPlaybookTotalTextBytes)
	}
	if c.BarkEncryptionKey != "" {
		switch len(c.BarkEncryptionKey) {
		case 16, 24, 32:
		default:
			return fmt.Errorf("bark encryption key must be 16, 24, or 32 bytes")
		}
	}
	if c.BarkEncryptionIV != "" && len(c.BarkEncryptionIV) != 16 {
		return fmt.Errorf("bark encryption IV must be 16 bytes")
	}
	if tz := strings.TrimSpace(c.ClusterTimeZone); tz != "" {
		if _, err := time.LoadLocation(tz); err != nil {
			return fmt.Errorf("invalid cluster timezone %q: %w", tz, err)
		}
	}
	return nil
}

func (c *Config) ScanPlan() scanplan.Plan {
	if c == nil {
		return scanplan.Default()
	}
	return scanplan.Plan{
		SchemaVersion:     scanplan.SchemaVersion,
		IncludeNamespaces: append([]string(nil), c.IncludeNamespaces...),
		ExcludeNamespaces: append([]string(nil), c.ExcludeNamespaces...),
		LabelSelector:     c.LabelSelector,
		Kinds:             append([]string(nil), c.ResourceKinds...),
		Names:             append([]string(nil), c.ResourceNames...),
		Analyzers:         append([]string(nil), c.Analyzers...),
		MaxConcurrency:    c.ScanConcurrency,
		Timeout:           c.ScanTimeout,
	}
}

var envPattern = regexp.MustCompile(`\$\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[=-]([^}]*))?\}`)

// ExpandEnvDefaults expands ${VAR:=default} and ${VAR:-default} patterns in s,
// falling back to os.Getenv or the provided default.
func ExpandEnvDefaults(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	return envPattern.ReplaceAllStringFunc(s, func(m string) string {
		sub := envPattern.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		key := sub[1]
		def := ""
		if len(sub) >= 3 {
			def = sub[2]
		}
		if val, ok := os.LookupEnv(key); ok && val != "" {
			return val
		}
		return def
	})
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return ExpandEnvDefaults(val)
	}
	return ExpandEnvDefaults(fallback)
}

func getEnvInt(key string, fallback int) int {
	if val := os.Getenv(key); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
	}
	return fallback
}

func getEnvInt64(key string, fallback int64) int64 {
	if val := os.Getenv(key); val != "" {
		if i, err := strconv.ParseInt(val, 10, 64); err == nil {
			return i
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	if parsed, err := strconv.ParseBool(strings.TrimSpace(val)); err == nil {
		return parsed
	}
	// A malformed security toggle must not silently disable protection.
	return true
}

func getEnvBoolFailClosed(key string, fallback bool) bool {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(val))
	return err == nil && parsed
}

func getEnvFloat(key string, fallback float64) float64 {
	if val := os.Getenv(key); val != "" {
		if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
			return f
		}
	}
	return fallback
}

// normalizeReasoningEffort gives a reasoning effort its canonical spelling.
// The triage provider profile decides which efforts are valid.
func normalizeReasoningEffort(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func splitCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}

	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	if val := os.Getenv(key); val != "" {
		if d, err := time.ParseDuration(val); err == nil {
			return d
		}
	}
	return fallback
}

func normalizePlaybookLearningMode(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return DefaultPlaybookLearningMode
	}
	return value
}

func validPlaybookLearningMode(value string) bool {
	switch normalizePlaybookLearningMode(value) {
	case "AUTO_DRAFT", "OBSERVE_ONLY", "DISABLED":
		return true
	default:
		return false
	}
}

func validatePlaybookPolicyList(name string, values []string) error {
	if len(values) > MaxPlaybookPolicyListItems {
		return fmt.Errorf("%s exceeds maximum of %d", name, MaxPlaybookPolicyListItems)
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if len(value) > MaxPlaybookPolicyTextBytes || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("%s contains an invalid value", name)
		}
	}
	return nil
}

func finiteConfidence(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 1
}

func redactString(value *string) {
	if strings.TrimSpace(*value) != "" {
		*value = "<redacted>"
	}
}

func redactStringSlice(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	redacted := make([]string, len(values))
	for index, raw := range values {
		if strings.TrimSpace(raw) != "" {
			redacted[index] = "<redacted>"
		}
	}
	return redacted
}

func redactHeaderValues(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	redacted := make([]string, 0, len(values))
	for _, raw := range values {
		key, _, ok := strings.Cut(raw, ":")
		if !ok {
			redacted = append(redacted, "<redacted>")
			continue
		}
		redacted = append(redacted, strings.TrimSpace(key)+":<redacted>")
	}
	return redacted
}
