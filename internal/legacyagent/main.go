package legacyagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	server "github.com/kubebee-com/sre/internal/legacyserver"
	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/buildinfo"
	"github.com/kubebee-com/sre/pkg/cache"
	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/grpcapi"
	"github.com/kubebee-com/sre/pkg/integration"
	"github.com/kubebee-com/sre/pkg/metrics"
	"github.com/kubebee-com/sre/pkg/notifier"
	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/scanplan"
	"github.com/kubebee-com/sre/pkg/scheduler"
	"github.com/kubebee-com/sre/pkg/triage"
	"google.golang.org/grpc"
)

type startupReadiness struct {
	initialScanReady atomic.Bool
}

type providerMetricsObserver struct {
	registry *metrics.Registry
}

func (o providerMetricsObserver) ObserveProviderUsage(provider, _ string, usage triage.ProviderTokenUsage) {
	if o.registry == nil {
		return
	}
	o.registry.ObserveProviderRequest(provider, nil)
	o.registry.ObserveProviderUsage(provider, usage.InputTokens, usage.OutputTokens, usage.TotalTokens)
}

func (o providerMetricsObserver) ObserveProviderError(provider, _ string, kind triage.ProviderErrorKind) {
	if o.registry == nil {
		return
	}
	o.registry.ObserveProviderRequest(provider, errors.New(string(kind)))
}

type observedTriageProvider struct {
	provider triage.TriageProvider
	observer triage.ProviderObserver
}

type observedStructuredTriageProvider struct {
	observedTriageProvider
}

func observeTriageProvider(provider triage.TriageProvider, observer triage.ProviderObserver) triage.TriageProvider {
	observed := observedTriageProvider{provider: provider, observer: observer}
	if _, ok := provider.(triage.StructuredTaskRunner); ok {
		return observedStructuredTriageProvider{observedTriageProvider: observed}
	}
	return observed
}

func (p observedTriageProvider) Name() string {
	if p.provider == nil {
		return ""
	}
	return p.provider.Name()
}

func (p observedTriageProvider) Diagnose(ctx context.Context, issue *scanner.Issue) (*triage.Diagnosis, error) {
	return p.provider.Diagnose(triage.WithProviderObserver(ctx, p.observer), issue)
}

func (p observedTriageProvider) Explain(ctx context.Context, query string, issue *scanner.Issue) (string, error) {
	return p.provider.Explain(triage.WithProviderObserver(ctx, p.observer), query, issue)
}

func (p observedStructuredTriageProvider) RunStructured(ctx context.Context, task triage.StructuredTask) (triage.StructuredTaskResult, error) {
	runner, ok := p.provider.(triage.StructuredTaskRunner)
	if !ok {
		return triage.StructuredTaskResult{}, triage.ErrStructuredTaskUnsupported
	}
	return runner.RunStructured(triage.WithProviderObserver(ctx, p.observer), task)
}

type runtimeGRPCConfig struct {
	config *config.Config
}

func (c runtimeGRPCConfig) GetConfig(ctx context.Context) (interface{}, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.config == nil {
		return nil, fmt.Errorf("configuration is unavailable")
	}
	return map[string]interface{}{
		"event_driven_scanning":         c.config.EventDrivenScanning,
		"event_queue_capacity":          c.config.EventQueueCapacity,
		"event_debounce":                c.config.EventDebounce.String(),
		"schema_version":                "config/v1",
		"port":                          c.config.Port,
		"grpc_port":                     c.config.GRPCPort,
		"scan_interval":                 c.config.ScanInterval.String(),
		"scan_jitter":                   c.config.ScanJitter.String(),
		"leader_election":               c.config.LeaderElection,
		"leader_election_namespace":     sanitizer.DefaultRedactor().SanitizeText(c.config.LeaderElectionNamespace),
		"leader_election_id":            sanitizer.DefaultRedactor().SanitizeText(c.config.LeaderElectionID),
		"enable_aws_eks":                c.config.EnableAWSEKS,
		"aws_region":                    sanitizer.DefaultRedactor().SanitizeText(c.config.AWSRegion),
		"eks_cluster_name":              sanitizer.DefaultRedactor().SanitizeText(c.config.EKSClusterName),
		"namespace":                     sanitizer.DefaultRedactor().SanitizeText(c.config.Namespace),
		"openai_provider":               sanitizer.DefaultRedactor().SanitizeText(c.config.OpenAIProvider),
		"openai_mode":                   sanitizer.DefaultRedactor().SanitizeText(c.config.OpenAIMode),
		"openai_wire_api":               sanitizer.DefaultRedactor().SanitizeText(effectiveWireAPI(c.config)),
		"openai_reasoning_effort":       sanitizer.DefaultRedactor().SanitizeText(c.config.OpenAIReasoningEffort),
		"openai_model":                  sanitizer.DefaultRedactor().SanitizeText(c.config.OpenAIModel),
		"openai_headers_configured":     len(c.config.OpenAIHeaders) > 0,
		"public_url":                    sanitizer.DefaultRedactor().SanitizeURL(c.config.PublicURL),
		"require_api_token":             c.config.RequireAPIToken,
		"allowed_origins":               append([]string(nil), c.config.AllowedOrigins...),
		"include_namespaces":            append([]string(nil), c.config.IncludeNamespaces...),
		"exclude_namespaces":            append([]string(nil), c.config.ExcludeNamespaces...),
		"label_selector":                sanitizer.DefaultRedactor().SanitizeText(c.config.LabelSelector),
		"resource_kinds":                append([]string(nil), c.config.ResourceKinds...),
		"resource_names":                append([]string(nil), c.config.ResourceNames...),
		"analyzers":                     append([]string(nil), c.config.Analyzers...),
		"scan_concurrency":              c.config.ScanConcurrency,
		"scan_timeout":                  c.config.ScanTimeout.String(),
		"history_dir_configured":        strings.TrimSpace(c.config.HistoryDir) != "",
		"cache_enabled":                 strings.TrimSpace(c.config.CacheDir) != "" && strings.TrimSpace(c.config.CacheEncryptionKey) != "",
		"cache_dir_configured":          strings.TrimSpace(c.config.CacheDir) != "",
		"cache_ttl":                     c.config.CacheTTL.String(),
		"cache_max_entries":             c.config.CacheMaxEntries,
		"cache_max_value_bytes":         c.config.CacheMaxValueBytes,
		"database_url_configured":       strings.TrimSpace(c.config.DatabaseURL) != "",
		"playbook_enabled":              c.config.PlaybookEnabled,
		"playbook_learning_mode":        c.config.PlaybookLearningMode,
		"playbook_min_confidence":       c.config.PlaybookMinConfidence,
		"playbook_allowed_actions":      append([]string(nil), c.config.PlaybookAllowedActions...),
		"playbook_allowed_namespaces":   append([]string(nil), c.config.PlaybookAllowedNamespaces...),
		"playbook_allowed_kinds":        append([]string(nil), c.config.PlaybookAllowedKinds...),
		"playbook_max_source_bytes":     c.config.PlaybookMaxSourceBytes,
		"playbook_max_step_count":       c.config.PlaybookMaxStepCount,
		"playbook_max_total_text_bytes": c.config.PlaybookMaxTotalTextBytes,
		"grpc_tls_enabled":              strings.TrimSpace(c.config.GRPCTLSCertFile) != "" || strings.TrimSpace(c.config.GRPCTLSKeyFile) != "",
		"grpc_mtls_enabled":             strings.TrimSpace(c.config.GRPCTLSClientCAFile) != "",
		"grpc_reflection":               c.config.GRPCReflection,
	}, nil
}

func effectiveWireAPI(cfg *config.Config) string {
	if cfg == nil {
		return string(triage.WireAPIChat)
	}
	if wireAPI := strings.ToLower(strings.TrimSpace(cfg.OpenAIWireAPI)); wireAPI != "" {
		return wireAPI
	}
	if strings.EqualFold(strings.TrimSpace(cfg.OpenAIProvider), "codex") {
		return string(triage.WireAPIResponses)
	}
	return string(triage.WireAPIChat)
}

func runtimeEndpointDisplay(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "Masked"
	}
	return parsed.Scheme + "://" + parsed.Host
}

func (r *startupReadiness) Ready() bool {
	return r != nil && r.initialScanReady.Load()
}

func (r *startupReadiness) MarkScanResult(err error) {
	if r != nil && err == nil {
		r.initialScanReady.Store(true)
	}
}

func LegacyMain() {
	args := normalizePlaybookEnabledArgs(os.Args[1:])
	if hasVersionFlag(args) {
		fmt.Println(buildinfo.String())
		return
	}
	if firstCLICommand(args) == "guardrail-proxy" {
		if err := runGuardrailProxyCommand(args); err != nil {
			fmt.Fprintln(os.Stderr, sanitizer.DefaultRedactor().SafeLogValue(err.Error()))
			os.Exit(1)
		}
		return
	}
	if isCLIInvocation(args) {
		if err := runCLIInvocation(args); err != nil {
			fmt.Fprintln(os.Stderr, sanitizer.DefaultRedactor().SafeLogValue(err.Error()))
			os.Exit(1)
		}
		return
	}
	cfg, err := loadResolvedConfig(removeCommandArg(args, "serve"))
	if err != nil {
		log.Fatalf("Failed to load configuration: %s", sanitizer.DefaultRedactor().SafeLogValue(err.Error()))
	}
	if cfg.RequireAPIToken && strings.TrimSpace(cfg.APIToken) == "" {
		log.Fatal("SRE_API_TOKEN must be nonblank when SRE_REQUIRE_API_TOKEN is enabled")
	}
	if cfg.RequireAPIToken && strings.TrimSpace(cfg.DataDir) == "" {
		log.Fatal("SRE_DATA_DIR must be configured when authenticated production mode is enabled")
	}
	if cfg.GRPCPort != 0 && (cfg.GRPCPort < 1 || cfg.GRPCPort > 65535 || cfg.GRPCPort == cfg.Port) {
		log.Fatal("SRE_GRPC_PORT must be a valid port different from PORT")
	}
	if cfg.GRPCPort != 0 && strings.TrimSpace(cfg.APIToken) == "" {
		log.Fatal("SRE_API_TOKEN must be configured when SRE_GRPC_PORT is enabled")
	}
	sanitizer.ConfigureDefaultRedactor(providerSecretValues(cfg)...)
	log.Println("Initializing Kubebee SRE Agent...")

	// 1. Initialize Kubernetes Client
	k8sClient, kubeRESTConfig, err := buildKubeClients(cfg.Kubeconfig)
	if err != nil {
		log.Fatalf("Failed to initialize Kubernetes client: %s", sanitizeLog(cfg, err.Error()))
	}

	// 2. Initialize Triage Provider and the shared private metrics registry.
	// The registry is created before the provider so cache operations are
	// observable through the same authenticated metrics endpoint as scans.
	metricsRegistry := metrics.NewRegistry()
	triageProvider, err := buildTriageProvider(cfg, metricsRegistry)
	if err != nil {
		log.Fatalf("Failed to initialize triage provider: %s", sanitizeLog(cfg, err.Error()))
	}
	triageProvider = observeTriageProvider(triageProvider, providerMetricsObserver{registry: metricsRegistry})
	if asksModel(triageProvider) {
		// Every scan asks for the diagnosis of every serious finding. The
		// memo spares a model the findings it has diagnosed recently.
		triageProvider = triage.NewMemoizedProvider(triageProvider)
	}
	log.Printf("Selected Triage Provider: %s", sanitizeLog(cfg, triageProvider.Name()))

	// 3. Initialize Scanner, Remediation Engine, and Notifier
	log.Printf("Startup: Initializing typed scanner...")
	redactionSecrets := providerSecretValues(cfg)
	typedScanner := scanner.NewClusterScanner(k8sClient)
	var clusterScanner server.Scanner = typedScanner
	log.Printf("Startup: Initializing dynamic scanner...")
	if dynamicClient, dynamicErr := dynamic.NewForConfig(kubeRESTConfig); dynamicErr != nil {
		log.Printf("Optional dynamic Kubernetes client unavailable; continuing with typed analyzers: %s", sanitizeLog(cfg, dynamicErr.Error()))
	} else {
		clusterScanner = scanner.NewClusterScannerWithDynamicClient(k8sClient, dynamicClient)
	}
	if strings.TrimSpace(cfg.ClusterTimeZone) != "" {
		if tzAware, ok := clusterScanner.(interface{ SetDefaultTimeZone(string) error }); ok {
			if tzErr := tzAware.SetDefaultTimeZone(cfg.ClusterTimeZone); tzErr != nil {
				log.Printf("Invalid cluster timezone %q; falling back to container local time: %s", sanitizeLog(cfg, cfg.ClusterTimeZone), sanitizeLog(cfg, tzErr.Error()))
			}
		}
	}
	if solverNSAware, ok := clusterScanner.(interface{ SetSolverNamespace(string) }); ok {
		solverNSAware.SetSolverNamespace(cfg.AgentSolverNamespace)
	}
	if cfg.EnableAWSEKS {
		registrar, registrarOK := clusterScanner.(integration.AnalyzerRegistrar)
		if !registrarOK {
			log.Printf("AWS/EKS integration unavailable: scanner does not support analyzer registration")
		} else if activateErr := activateConfiguredIntegrations(context.Background(), cfg, registrar, redactionSecrets); activateErr != nil {
			log.Printf("AWS/EKS integration unavailable: %s", sanitizeLog(cfg, activateErr.Error()))
		} else {
			log.Printf("AWS/EKS read-only integration activated")
		}
	}
	var scanHistory scanner.HistoryStore
	historyDir := cfg.HistoryDir
	if historyDir == "" && strings.TrimSpace(cfg.DataDir) != "" {
		historyDir = filepath.Join(cfg.DataDir, "scan-history")
	}
	if historyDir != "" {
		log.Printf("Startup: Initializing scan history store at %s...", historyDir)
		scanHistory, err = scanner.NewFileHistoryStore(historyDir)
		if err != nil {
			log.Fatalf("Failed to initialize scan history store: %s", sanitizeLog(cfg, err.Error()))
		}
		if historyAware, ok := clusterScanner.(interface{ SetHistoryStore(scanner.HistoryStore) }); ok {
			historyAware.SetHistoryStore(scanHistory)
		} else {
			typedScanner.SetHistoryStore(scanHistory)
		}
	}
	var proposalStore remediation.ProposalStore
	if strings.TrimSpace(cfg.DataDir) != "" {
		log.Printf("Startup: Initializing proposal store at %s...", cfg.DataDir)
		proposalStore, err = remediation.NewFileProposalStore(cfg.DataDir)
		if err != nil {
			log.Fatalf("Failed to initialize durable proposal store: %s", sanitizeLog(cfg, err.Error()))
		}
	} else {
		log.Printf("Startup: Initializing memory proposal store...")
		proposalStore = remediation.NewMemoryProposalStore()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log.Printf("Startup: Initializing webhook and Bark notifiers...")
	webhookNotifier := notifier.NewWebhookNotifier(cfg.WebhookURL, cfg.PublicURL, redactionSecrets...)
	barkNotifier := buildBarkNotifier(cfg, redactionSecrets)
	if barkNotifier.HasBarkConfig() {
		log.Printf("Startup: Bark push notifications enabled (group=%s targets=%d)", cfg.BarkGroup, len(barkNotifier.MaskedTargets()))
	} else if base := barkNotifier.PreconfiguredServerURL(); base != "" {
		log.Printf("Startup: Bark server preconfigured (%s); awaiting device keys", sanitizeLog(cfg, base))
	}
	combinedNotifier := multiProposalNotifier{webhook: webhookNotifier, bark: barkNotifier}

	log.Printf("Startup: Initializing playbooks...")
	playbookService, closePlaybooks := startPlaybooks(context.Background(), cfg, triageProvider, metricsRegistry)
	defer closePlaybooks()
	verificationOptions := remediation.EngineVerificationOptions{
		VerificationTimeout:   cfg.AgentSolverVerifyTimeout,
		AgentExecutionTimeout: remediationAgentExecutionTimeout(cfg.AgentSolverTimeout),
	}
	if playbookService != nil {
		verificationOptions.OutcomeObserver = playbookService
		verificationOptions.OutcomeObserverTimeout = time.Minute
	}
	var baseTerminalObserver remediation.OutcomeObserver
	if playbookService != nil {
		baseTerminalObserver = playbookAuditObserver{service: playbookService}
	}
	verificationOptions.TerminalObserver = barkTerminalObserver{
		next: baseTerminalObserver,
		bark: barkNotifier,
	}
	log.Printf("Startup: Initializing remediation engine...")
	agentSolver := buildAgentSolver(cfg, k8sClient, redactionSecrets)
	remediationExecutor := remediation.NewExecutorWithAgent(k8sClient, agentSolver)
	remediationEngine := remediation.NewEngineWithVerificationOptions(k8sClient, remediation.EngineOptions{
		Store:    proposalStore,
		Executor: remediationExecutor,
	}, verificationOptions)
	if playbookService != nil {
		playbookService.SetProposalCreator(remediationEngine)
	}
	autoInvestigator := NewAutoInvestigator(ctx, cfg, agentSolver, remediationEngine, scanHistory, combinedNotifier)
	var reSolveFn func(context.Context, string, string, string, string) error
	if agentSolver != nil {
		reSolveFn = autoInvestigator.ReSolveProposalFn()
	}
	alertmanagerNotifier, amErr := notifier.NewAlertmanagerNotifier(notifier.AlertmanagerOptions{
		Endpoint:       cfg.AlertmanagerURL,
		MinSeverity:    cfg.AlertmanagerMinSeverity,
		IncludePosture: cfg.AlertmanagerIncludePosture,
		PublicURL:      cfg.PublicURL,
		ClusterName:    cfg.EKSClusterName,
		SecretValues:   redactionSecrets,
	})
	if amErr != nil {
		log.Printf("Warning: Alertmanager integration disabled: %s", sanitizeLog(cfg, amErr.Error()))
		alertmanagerNotifier = nil
	} else if alertmanagerNotifier != nil && alertmanagerNotifier.Enabled() {
		log.Printf("Startup: Alertmanager integration enabled (min severity: %s, include posture: %t)", cfg.AlertmanagerMinSeverity, cfg.AlertmanagerIncludePosture)
	}
	readiness := &startupReadiness{}

	var reposCount int
	if agentSolver != nil {
		reposCount = len(agentSolver.Config().EffectiveRepos())
	} else if parsedRepos, parseErr := agentharness.ParseGitRepoConfigs(cfg.AgentSolverReposJSON); parseErr == nil {
		reposCount = len(parsedRepos)
	}
	if reposCount == 0 && strings.TrimSpace(cfg.AgentSolverGitOpsRepo) != "" {
		reposCount = 1
	}

	log.Printf("Startup: Initializing Auto-Maintenance service...")
	maintenanceService := buildMaintenanceService(cfg, k8sClient)

	// 4. Initialize Web Server & Dashboard
	log.Printf("Startup: Initializing API server on port %d...", cfg.Port)
	apiServer := server.NewServer(cfg.Port, clusterScanner, triageProvider, remediationEngine, webhookNotifier, server.ServerOptions{
		APIToken:                  cfg.APIToken,
		RequireAPIToken:           cfg.RequireAPIToken,
		OIDCIssuer:                cfg.OIDCIssuer,
		OIDCClientID:              cfg.OIDCClientID,
		OIDCClientSecret:          cfg.OIDCClientSecret,
		OIDCScopes:                cfg.OIDCScopes,
		OIDCAllowedGroups:         cfg.OIDCAllowedGroups,
		OIDCProxyClientIDs:        cfg.OIDCProxyClientIDs,
		OIDCAutoLogin:             cfg.OIDCAutoLogin,
		PublicURL:                 cfg.PublicURL,
		AllowedOrigins:            cfg.AllowedOrigins,
		TrustedClientIPHeader:     cfg.TrustedClientIPHeader,
		TrustedProxyCIDRs:         cfg.TrustedProxyCIDRs,
		MaxBodyBytes:              cfg.MaxBodyBytes,
		RequestsPerMinute:         cfg.RequestsPerMinute,
		RequestBurst:              cfg.RequestBurst,
		RedactionSecrets:          redactionSecrets,
		Readiness:                 readiness.Ready,
		Metrics:                   metricsRegistry,
		Alertmanager:              alertmanagerNotifier,
		Bark:                      barkNotifier,
		AlertmanagerWebhookSecret: cfg.AlertmanagerWebhookSecret,
		OnAlertmanagerIssues: func(firing []*scanner.Issue, resolvedIDs []string) {
			for _, issue := range firing {
				if autoInvestigator != nil && autoInvestigator.ShouldManageIssue(issue) {
					autoInvestigator.ConsiderIssueImmediate(providerIssue(cfg, issue))
				}
			}
			if len(resolvedIDs) > 0 {
				closeResolvedAlertProposals(ctx, cfg, remediationEngine, agentSolver, resolvedIDs)
			}
		},
		Playbooks:       playbookService,
		Maintenance:     maintenanceService,
		AgentSolver:     agentSolver,
		ReSolveProposal: reSolveFn,
		Runtime: server.RuntimeSettings{
			OpenAIProvider:            cfg.OpenAIProvider,
			OpenAIMode:                cfg.OpenAIMode,
			OpenAIWireAPI:             effectiveWireAPI(cfg),
			OpenAIModel:               cfg.OpenAIModel,
			OpenAIAPIEndpointDisplay:  runtimeEndpointDisplay(cfg.OpenAIAPIEndpoint),
			ScanInterval:              cfg.ScanInterval.String(),
			ScanJitter:                cfg.ScanJitter.String(),
			EventDrivenScanning:       cfg.EventDrivenScanning,
			EventQueueCapacity:        cfg.EventQueueCapacity,
			EventDebounce:             cfg.EventDebounce.String(),
			CacheEnabled:              strings.TrimSpace(cfg.CacheDir) != "" && strings.TrimSpace(cfg.CacheEncryptionKey) != "",
			CacheConfigured:           strings.TrimSpace(cfg.CacheDir) != "",
			AlertmanagerConfigured:    alertmanagerNotifier != nil && alertmanagerNotifier.Enabled(),
			AgentSolverEnabled:        agentSolver != nil,
			AgentSolverDefaultHarness: cfg.AgentSolverHarness,
			AgentSolverRuntimeClass:   cfg.AgentSolverRuntimeClass,
			AgentSolverMode:           cfg.AgentSolverMode,
			AgentSolverAutoPREnabled:  cfg.AgentSolverAutoPREnabled,
			AgentSolverAutoPRDraft:    cfg.AgentSolverAutoPRDraft,
			AgentSolverReposCount:     reposCount,
		},
	})

	var grpcServer *grpc.Server
	var grpcListener net.Listener
	if cfg.GRPCPort > 0 {
		grpcTLS, tlsErr := loadGRPCTLSConfig(cfg)
		if tlsErr != nil {
			log.Fatalf("Failed to initialize gRPC TLS: %s", sanitizeLog(cfg, tlsErr.Error()))
		}
		grpcConfig := runtimeGRPCConfig{config: cfg}
		grpcServer, err = grpcapi.NewServer(clusterScanner, grpcapi.Options{
			APIToken:         cfg.APIToken,
			RequireAPIToken:  true,
			SecretValues:     redactionSecrets,
			Config:           grpcConfig,
			TLSConfig:        grpcTLS,
			EnableReflection: cfg.GRPCReflection,
		})
		if err != nil {
			log.Fatalf("Failed to initialize gRPC server: %s", sanitizeLog(cfg, err.Error()))
		}
		grpcListener, err = net.Listen("tcp", fmt.Sprintf(":%d", cfg.GRPCPort))
		if err != nil {
			log.Fatalf("Failed to bind gRPC server: %s", sanitizeLog(cfg, err.Error()))
		}
		go func() {
			if serveErr := grpcServer.Serve(grpcListener); serveErr != nil {
				log.Printf("gRPC server terminated: %s", sanitizeLog(cfg, serveErr.Error()))
			}
		}()
	}

	stopRetention, err := startRetentionWorkers(ctx, map[string]any{
		"scan-history": scanHistory, "proposals": proposalStore,
	}, retentionSweepInterval, func(name string, removed int, sweepErr error) {
		if sweepErr != nil {
			log.Printf("Retention sweep failed store=%s: %s", name, sanitizeLog(cfg, sweepErr.Error()))
			return
		}
		log.Printf("Retention sweep completed store=%s removed=%d", name, removed)
	})
	if err != nil {
		log.Fatalf("Failed to initialize retention: %s", sanitizeLog(cfg, err.Error()))
	}
	defer stopRetention()
	log.Printf("Retention policy active: resolved findings=72h terminal proposals=7d interval=%s; active work and audit records preserved", retentionSweepInterval)

	// 5. Start Web UI & API Server
	log.Printf("Startup: Launching API server goroutine...")
	go func() {
		log.Printf("Startup: Calling apiServer.Start...")
		if err := apiServer.Start(ctx); err != nil && err != rest.ErrNotInCluster {
			log.Printf("HTTP server terminated: %s", sanitizeLog(cfg, err.Error()))
		}
	}()

	// 6. Start Background Proactive Scanner Loop
	log.Printf("Startup: Launching scanner loop goroutine...")
	go runScannerLoopWithAutoInvestigator(ctx, cfg, clusterScanner, triageProvider, remediationEngine, combinedNotifier, apiServer, readiness, k8sClient, autoInvestigator)

	// Graceful Shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	log.Printf("Startup: SRE Agent initialization complete, waiting for signals...")
	<-sigCh
	log.Println("Received termination signal, shutting down Kubebee SRE Agent...")
	cancel()
	stopRetention()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = autoInvestigator.Wait(shutdownCtx)
	if grpcServer != nil {
		grpcDone := make(chan struct{})
		go func() {
			grpcServer.GracefulStop()
			close(grpcDone)
		}()
		select {
		case <-grpcDone:
		case <-shutdownCtx.Done():
			grpcServer.Stop()
		}
	}
	if grpcListener != nil {
		_ = grpcListener.Close()
	}
	_ = apiServer.Shutdown(shutdownCtx)
	_ = remediationEngine.Close()
	_ = proposalStore.Close()
	if scanHistory != nil {
		_ = scanHistory.Close()
	}
	log.Println("Kubebee SRE Agent stopped cleanly.")
}

func runGuardrailProxyCommand(args []string) error {
	var cmdArgs []string
	for i, a := range args {
		if a == "guardrail-proxy" {
			cmdArgs = args[i+1:]
			break
		}
	}
	fs := flag.NewFlagSet("guardrail-proxy", flag.ContinueOnError)
	var healthcheck bool
	var healthcheckURL string
	fs.BoolVar(&healthcheck, "healthcheck", false, "Check local guardrail-proxy /healthz endpoint and exit")
	fs.StringVar(&healthcheckURL, "healthcheck-url", "", "Override guardrail-proxy /healthz URL")
	if err := fs.Parse(cmdArgs); err != nil {
		return err
	}
	if healthcheck {
		hcCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return agentharness.RunGuardrailProxyHealthcheck(hcCtx, healthcheckURL)
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return agentharness.RunGuardrailProxyFromEnv(sigCtx)
}

func buildBarkNotifier(cfg *config.Config, redactionSecrets []string) *notifier.BarkNotifier {
	if cfg == nil {
		return notifier.NewBarkNotifier(notifier.BarkOptions{SecretValues: redactionSecrets})
	}
	return notifier.NewBarkNotifier(notifier.BarkOptions{
		URL:                  cfg.BarkURL,
		DeviceKeys:           cfg.BarkDeviceKeys,
		ProxyURL:             cfg.BarkProxyURL,
		Group:                cfg.BarkGroup,
		Sound:                cfg.BarkSound,
		PublicURL:            cfg.PublicURL,
		EncryptionKey:        cfg.BarkEncryptionKey,
		EncryptionIV:         cfg.BarkEncryptionIV,
		AllowedHTTPSHosts:    cfg.BarkAllowedHTTPSHosts,
		AllowedInternalHosts: cfg.BarkAllowedInternalHosts,
		SecretValues:         redactionSecrets,
	})
}

const agentExecutionTimeoutHeadroom = time.Minute

func remediationAgentExecutionTimeout(solverTimeout time.Duration) time.Duration {
	if solverTimeout <= 0 {
		solverTimeout = config.DefaultAgentSolverTimeout
	}
	return solverTimeout + agentExecutionTimeoutHeadroom
}

func buildAgentSolver(cfg *config.Config, k8sClient kubernetes.Interface, secretValues []string) agentharness.Runner {
	if cfg == nil || !cfg.AgentSolverEnabled {
		return nil
	}
	solverCfg := agentharness.Config{
		Enabled:                   true,
		DefaultHarness:            agentharness.HarnessKind(cfg.AgentSolverHarness),
		SandboxMode:               agentharness.SandboxMode(cfg.AgentSolverMode),
		Namespace:                 cfg.AgentSolverNamespace,
		Image:                     cfg.AgentSolverImage,
		RuntimeClassName:          cfg.AgentSolverRuntimeClass,
		RuntimeFallback:           cfg.AgentSolverRuntimeFallback,
		ProxyEnabled:              cfg.AgentSolverProxyEnabled,
		DisableProxy:              !cfg.AgentSolverProxyEnabled,
		ProxyImage:                cfg.AgentSolverProxyImage,
		EgressProxyURL:            cfg.AgentSolverEgressProxyURL,
		AllowedEgressHosts:        append([]string(nil), cfg.AgentSolverAllowedEgressHosts...),
		PlanServiceAccount:        cfg.AgentSolverPlanSA,
		ApplyServiceAccount:       cfg.AgentSolverApplySA,
		OpenAISecretName:          cfg.AgentSolverOpenAISecret,
		GitOpsRepoURL:             cfg.AgentSolverGitOpsRepo,
		GitOpsSecretName:          cfg.AgentSolverGitOpsSecret,
		GitOpsBaseBranch:          cfg.AgentSolverGitOpsBaseBranch,
		GitOpsBranchPrefix:        cfg.AgentSolverGitOpsBranchPrefix,
		GitOpsToken:               cfg.AgentSolverGitOpsToken,
		ReposJSON:                 cfg.AgentSolverReposJSON,
		DenyPaths:                 append([]string(nil), cfg.AgentSolverDenyPaths...),
		AutoPREnabled:             cfg.AgentSolverAutoPREnabled,
		AutoPRDraft:               cfg.AgentSolverAutoPRDraft,
		AutoPRMinConfidence:       cfg.AgentSolverAutoPRMinConfidence,
		AutoPRMaxOpen:             cfg.AgentSolverAutoPRMaxOpen,
		AutoPRCategories:          append([]string(nil), cfg.AgentSolverAutoPRCategories...),
		AutoPRCloseResolved:       cfg.AgentSolverAutoPRCloseResolved,
		AutoPRAutoMerge:           cfg.AgentSolverAutoPRAutoMerge,
		AutoPRAutoMergeCategories: append([]string(nil), cfg.AgentSolverAutoPRAutoMergeCats...),
		PrometheusURL:             cfg.AgentSolverPrometheusURL,
		AlertmanagerURL:           cfg.AgentSolverAlertmanagerURL,
		GitHubAppID:               cfg.GitHubAppID,
		GitHubAppInstallationID:   cfg.GitHubAppInstallationID,
		GitHubAppPrivateKey:       cfg.GitHubAppPrivateKey,
		Timeout:                   cfg.AgentSolverTimeout,
		VerifyTimeout:             cfg.AgentSolverVerifyTimeout,
		CodexBinary:               cfg.AgentSolverCodexBin,
		AgyBinary:                 cfg.AgentSolverAgyBin,
		Model:                     cfg.OpenAIModel,
		ReasoningEffort:           cfg.OpenAIReasoningEffort,
		WireAPI:                   effectiveWireAPI(cfg),
		APIEndpoint:               cfg.OpenAIAPIEndpoint,
		SecretValues:              secretValues,
	}.Normalized()
	if err := solverCfg.Validate(); err != nil {
		log.Printf("Warning: Agent solver disabled due to invalid config: %s", sanitizeLog(cfg, err.Error()))
		return nil
	}
	switch solverCfg.SandboxMode {
	case agentharness.SandboxModeLocal:
		log.Printf("Startup: Agent solver enabled (mode=local, default_harness=%s)", solverCfg.DefaultHarness)
		return agentharness.NewLocalRunner(solverCfg)
	case agentharness.SandboxModeK8sJob:
		log.Printf("Startup: Agent solver enabled (mode=k8s-job, default_harness=%s, runtime_class=%s, namespace=%s, auto_pr=%t, draft=%t, repos=%d, obs_prom=%t)",
			solverCfg.DefaultHarness, solverCfg.RuntimeClassName, solverCfg.Namespace, solverCfg.AutoPREnabled, solverCfg.AutoPRDraft, len(solverCfg.EffectiveRepos()), strings.TrimSpace(solverCfg.PrometheusURL) != "")
		return agentharness.NewK8sJobRunner(k8sClient, solverCfg)
	default:
		return nil
	}
}

func hasVersionFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--version" || arg == "-version" {
			return true
		}
	}
	return false
}

func isCLIInvocation(args []string) bool {
	switch firstCLICommand(args) {
	case "version", "scan", "explain", "analyzers", "docs", "config", "filters", "cache", "mcp", "support-bundle", "dump", "generate":
		return true
	case "serve":
		return false
	}
	return false
}

func removeCommandArg(args []string, command string) []string {
	result := make([]string, 0, len(args))
	removed := false
	for _, arg := range args {
		if !removed && strings.EqualFold(strings.TrimSpace(arg), command) {
			removed = true
			continue
		}
		result = append(result, arg)
	}
	return result
}

func runCLIInvocation(args []string) error {
	args = normalizePlaybookEnabledArgs(args)
	commandName := firstCLICommand(args)
	configPath := cliConfigPath(args)
	options := CLIOptions{
		Version:    buildinfo.String(),
		ConfigPath: configPath,
		SecretValues: []string{
			os.Getenv("OPENAI_API_KEY"),
			os.Getenv("SRE_API_TOKEN"),
			os.Getenv("WEBHOOK_URL"),
			os.Getenv("SRE_CACHE_ENCRYPTION_KEY"),
			os.Getenv("OPENAI_CUSTOM_HEADERS"),
		},
	}

	// Configuration and filter commands are deliberately usable without a
	// Kubernetes connection. Scan/analyzer/explain commands initialize only the
	// dependencies needed by that command.
	cfg, err := loadResolvedConfig(args)
	if err != nil {
		return err
	}
	options.RuntimeConfig = cfg
	options.SecretValues = append(options.SecretValues, providerSecretValues(cfg)...)
	var history scanner.HistoryStore
	var client kubernetes.Interface
	var kubeConfig *rest.Config
	if commandName == "scan" || commandName == "analyzers" || commandName == "mcp" || commandName == "support-bundle" || commandName == "dump" {
		client, kubeConfig, err = buildKubeClients(cfg.Kubeconfig)
		if err != nil {
			return fmt.Errorf("initialize Kubernetes client: %w", err)
		}
	}
	if commandName == "explain" {
		options.Triage, err = buildTriageProvider(cfg)
		if err != nil {
			return fmt.Errorf("initialize triage provider: %w", err)
		}
	}
	if commandName == "scan" || commandName == "analyzers" || commandName == "mcp" || commandName == "support-bundle" || commandName == "dump" {
		typed := scanner.NewClusterScanner(client)
		historyDir := cfg.HistoryDir
		if historyDir == "" && strings.TrimSpace(cfg.DataDir) != "" {
			historyDir = filepath.Join(cfg.DataDir, "scan-history")
		}
		if historyDir != "" {
			history, err = scanner.NewFileHistoryStore(historyDir)
			if err != nil {
				return fmt.Errorf("initialize scan history: %w", err)
			}
			typed.SetHistoryStore(history)
			defer history.Close()
		}
		var clusterScanner cliScanner = typed
		if kubeConfig != nil {
			if dynamicClient, dynamicErr := dynamic.NewForConfig(kubeConfig); dynamicErr == nil {
				clusterScanner = scanner.NewClusterScannerWithDynamicClient(client, dynamicClient)
				if history != nil {
					clusterScanner.(interface{ SetHistoryStore(scanner.HistoryStore) }).SetHistoryStore(history)
				}
			}
		}
		if cfg.EnableAWSEKS {
			registrar, registrarOK := clusterScanner.(integration.AnalyzerRegistrar)
			if !registrarOK {
				return errors.New("AWS/EKS integration requires a scanner analyzer registrar")
			}
			if err := activateConfiguredIntegrations(context.Background(), cfg, registrar, options.SecretValues); err != nil {
				return err
			}
		}
		options.Scanner = clusterScanner
		options.BundleScanner = clusterScanner.(cliResourceScanner)
		if commandName == "mcp" {
			mcpScanner, scannerOK := clusterScanner.(server.Scanner)
			if !scannerOK {
				return errors.New("MCP stdio requires a scanner with the server read-only contract")
			}
			mcpServer := server.NewServer(0, mcpScanner, nil, nil, nil, server.ServerOptions{
				APIToken:         cfg.APIToken,
				RedactionSecrets: options.SecretValues,
			})
			options.MCPStdio = mcpServer.ServeStdio
		}
	}
	root := NewRootCommand(options)
	root.SetArgs(args)
	return root.Execute()
}

func firstCLICommand(args []string) string {
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if strings.HasPrefix(arg, "-") {
			name := strings.TrimLeft(arg, "-")
			if equals := strings.IndexByte(name, '='); equals >= 0 {
				name = name[:equals]
			}
			if !strings.Contains(arg, "=") && cliFlagTakesValue(name) && index+1 < len(args) {
				index++
			}
			continue
		}
		return strings.ToLower(strings.TrimSpace(arg))
	}
	return ""
}

func cliFlagTakesValue(name string) bool {
	switch name {
	case "config", "api-token", "kubeconfig", "port", "grpc-port", "grpc-tls-cert-file", "grpc-tls-key-file", "grpc-tls-client-ca-file", "scan-interval", "scan-jitter", "leader-election-namespace", "leader-election-id", "leader-election-identity", "aws-region", "eks-cluster-name", "namespace", "openai-provider", "openai-mode", "openai-wire-api", "openai-reasoning-effort", "openai-api-key", "openai-model", "openai-api-endpoint", "openai-organization", "openai-proxy-url", "openai-headers", "custom-headers", "harness-command", "webhook-url", "alertmanager-url", "alertmanager-min-severity", "public-url", "allowed-origins", "trusted-client-ip-header", "trusted-proxy-cidrs", "max-body-bytes", "requests-per-minute", "request-burst", "data-dir", "cache-dir", "cache-ttl", "cache-max-entries", "cache-max-value-bytes", "include-namespaces", "exclude-namespaces", "label-selector", "resource-kinds", "resource-names", "analyzers", "scan-concurrency", "scan-timeout", "scan-history-dir", "cluster-timezone", "database-url", "playbook-learning-mode", "playbook-min-confidence", "playbook-allowed-actions", "playbook-allowed-namespaces", "playbook-allowed-kinds", "playbook-max-source-bytes", "playbook-max-step-count", "playbook-max-total-text-bytes", "playbook-max-sources", "playbook-max-steps", "filter", "include-namespace", "exclude-namespace", "kind", "name", "analyzer", "concurrency", "timeout", "output", "interactive", "include-resource", "event-queue-capacity", "event-debounce", "openai-endpoint-allowlist":
		return true
	default:
		return false
	}
}

func cliConfigPath(args []string) string {
	for index, arg := range args {
		if arg == "--config" && index+1 < len(args) {
			return args[index+1]
		}
		if strings.HasPrefix(arg, "--config=") {
			return strings.TrimPrefix(arg, "--config=")
		}
	}
	return ""
}

func loadResolvedConfig(args []string) (*config.Config, error) {
	cfg, _, err := config.ResolveConfig(config.ResolveOptions{
		Path:  cliConfigPath(args),
		Flags: configFlagsFromArgs(args),
	})
	return cfg, err
}

func configFlagsFromArgs(args []string) map[string]string {
	known := map[string]string{
		"api-token": "api-token", "kubeconfig": "kubeconfig", "port": "port", "grpc-port": "grpc-port", "grpc-tls-cert-file": "grpc-tls-cert-file", "grpc-tls-key-file": "grpc-tls-key-file", "grpc-tls-client-ca-file": "grpc-tls-client-ca-file", "grpc-reflection": "grpc-reflection", "scan-interval": "scan-interval", "scan-jitter": "scan-jitter", "event-driven-scanning": "event-driven-scanning", "event-queue-capacity": "event-queue-capacity", "event-debounce": "event-debounce",
		"leader-election": "leader-election", "leader-election-namespace": "leader-election-namespace", "leader-election-id": "leader-election-id", "leader-election-identity": "leader-election-identity",
		"enable-aws-eks": "enable-aws-eks", "aws-region": "aws-region", "eks-cluster-name": "eks-cluster-name",
		"namespace": "namespace", "openai-provider": "openai-provider", "openai-mode": "openai-mode", "openai-wire-api": "openai-wire-api", "openai-reasoning-effort": "openai-reasoning-effort", "openai-api-key": "openai-api-key", "openai-model": "openai-model",
		"openai-api-endpoint": "openai-api-endpoint", "openai-endpoint-allowlist": "openai-endpoint-allowlist", "openai-organization": "openai-organization", "openai-proxy-url": "openai-proxy-url", "openai-headers": "openai-headers", "custom-headers": "openai-headers",
		"alertmanager-url": "alertmanager-url", "alertmanager-min-severity": "alertmanager-min-severity", "alertmanager-include-posture": "alertmanager-include-posture",
		"alertmanager-webhook-secret": "alertmanager-webhook-secret",
		"agent-solver-repos-json":     "agent-solver-repos-json", "agent-solver-deny-paths": "agent-solver-deny-paths",
		"agent-solver-auto-pr-enabled": "agent-solver-auto-pr-enabled", "agent-solver-auto-pr-draft": "agent-solver-auto-pr-draft",
		"agent-solver-auto-pr-min-confidence": "agent-solver-auto-pr-min-confidence", "agent-solver-auto-pr-max-open": "agent-solver-auto-pr-max-open",
		"agent-solver-auto-pr-categories": "agent-solver-auto-pr-categories", "agent-solver-auto-pr-close-resolved": "agent-solver-auto-pr-close-resolved",
		"agent-solver-auto-pr-auto-merge": "agent-solver-auto-pr-auto-merge", "agent-solver-auto-pr-auto-merge-categories": "agent-solver-auto-pr-auto-merge-categories",
		"agent-solver-prometheus-url": "agent-solver-prometheus-url", "agent-solver-alertmanager-url": "agent-solver-alertmanager-url",
		"github-app-id": "github-app-id", "github-app-installation-id": "github-app-installation-id", "github-app-private-key": "github-app-private-key",
		"harness-command": "harness-command", "webhook-url": "webhook-url", "public-url": "public-url",
		"require-api-token": "require-api-token", "allowed-origins": "allowed-origins", "trusted-client-ip-header": "trusted-client-ip-header",
		"trusted-proxy-cidrs": "trusted-proxy-cidrs", "max-body-bytes": "max-body-bytes", "requests-per-minute": "requests-per-minute",
		"request-burst": "request-burst", "data-dir": "data-dir", "cache-dir": "cache-dir", "cache-ttl": "cache-ttl", "cache-max-entries": "cache-max-entries", "cache-max-value-bytes": "cache-max-value-bytes", "include-namespaces": "include-namespaces", "exclude-namespaces": "exclude-namespaces",
		"label-selector": "label-selector", "resource-kinds": "resource-kinds", "resource-names": "resource-names", "analyzers": "analyzers",
		"scan-concurrency": "scan-concurrency", "scan-timeout": "scan-timeout", "scan-history-dir": "scan-history-dir", "cluster-timezone": "cluster-timezone",
		"database-url": "database-url", "playbook-enabled": "playbook-enabled", "playbook-learning-mode": "playbook-learning-mode", "playbook-min-confidence": "playbook-min-confidence",
		"playbook-allowed-actions": "playbook-allowed-actions", "playbook-allowed-namespaces": "playbook-allowed-namespaces", "playbook-allowed-kinds": "playbook-allowed-kinds",
		"playbook-max-source-bytes": "playbook-max-source-bytes", "playbook-max-step-count": "playbook-max-step-count", "playbook-max-total-text-bytes": "playbook-max-total-text-bytes",
		"playbook-max-sources": "playbook-max-source-bytes", "playbook-max-steps": "playbook-max-step-count",
	}
	result := make(map[string]string)
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		value := ""
		if equals := strings.IndexByte(name, '='); equals >= 0 {
			value = name[equals+1:]
			name = name[:equals]
		} else if name == "playbook-enabled" && index+1 < len(args) && isBoolLiteral(args[index+1]) {
			value = strings.ToLower(strings.TrimSpace(args[index+1]))
			index++
		} else if index+1 < len(args) && cliFlagTakesValue(name) && cliTokenCanBeValue(args[index+1]) {
			value = args[index+1]
			index++
		} else if name == "require-api-token" || name == "leader-election" || name == "enable-aws-eks" || name == "grpc-reflection" || name == "playbook-enabled" || name == "event-driven-scanning" {
			value = "true"
		} else {
			continue
		}
		if canonical, ok := known[name]; ok {
			if repeatableConfigFlag(canonical) {
				if existing, exists := result[canonical]; exists && existing != "" && value != "" {
					result[canonical] = existing + "," + value
				} else {
					result[canonical] = value
				}
			} else {
				result[canonical] = value
			}
		}
	}
	return result
}

func repeatableConfigFlag(name string) bool {
	switch name {
	case "openai-headers", "playbook-allowed-actions", "playbook-allowed-namespaces", "playbook-allowed-kinds":
		return true
	default:
		return false
	}
}

func cliTokenCanBeValue(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return true
	}
	if !strings.HasPrefix(token, "-") {
		return true
	}
	_, err := strconv.ParseFloat(token, 64)
	return err == nil
}

func normalizePlaybookEnabledArgs(args []string) []string {
	normalized := append([]string(nil), args...)
	for index := 0; index+1 < len(normalized); index++ {
		if normalized[index] != "--playbook-enabled" || !isBoolLiteral(normalized[index+1]) {
			continue
		}
		normalized[index] += "=" + strings.ToLower(strings.TrimSpace(normalized[index+1]))
		normalized = append(normalized[:index+1], normalized[index+2:]...)
	}
	return normalized
}

func isBoolLiteral(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "true") || strings.EqualFold(strings.TrimSpace(value), "false")
}

func activateConfiguredIntegrations(ctx context.Context, cfg *config.Config, registrar integration.AnalyzerRegistrar, secretValues []string) error {
	if cfg == nil || !cfg.EnableAWSEKS {
		return nil
	}
	if registrar == nil {
		return errors.New("scanner analyzer registrar is unavailable")
	}
	awsFactory, err := integration.NewAWSFactory(ctx, integration.AWSOptions{
		Region:         cfg.AWSRegion,
		ClusterName:    cfg.EKSClusterName,
		KubeconfigPath: cfg.Kubeconfig,
		SecretValues:   append([]string(nil), secretValues...),
	})
	if err != nil {
		return fmt.Errorf("initialize AWS/EKS integration: %w", err)
	}
	registry := integration.NewRegistry()
	if err := registry.Register(awsFactory); err != nil {
		return fmt.Errorf("register AWS/EKS integration: %w", err)
	}
	if err := registry.Activate(ctx, "aws-eks", registrar); err != nil {
		return fmt.Errorf("activate AWS/EKS integration: %w", err)
	}
	return nil
}

func loadGRPCTLSConfig(cfg *config.Config) (*tls.Config, error) {
	if cfg == nil {
		return nil, errors.New("gRPC configuration is unavailable")
	}
	certPath := strings.TrimSpace(cfg.GRPCTLSCertFile)
	keyPath := strings.TrimSpace(cfg.GRPCTLSKeyFile)
	caPath := strings.TrimSpace(cfg.GRPCTLSClientCAFile)
	if certPath == "" && keyPath == "" && caPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("both gRPC TLS certificate and key files are required")
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, errors.New("gRPC TLS certificate or key could not be loaded")
	}
	config := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}
	if caPath == "" {
		return config, nil
	}
	data, err := os.ReadFile(caPath)
	if err != nil {
		return nil, errors.New("gRPC client CA could not be loaded")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("gRPC client CA contains no valid certificates")
	}
	config.ClientCAs = pool
	config.ClientAuth = tls.RequireAndVerifyClientCert
	return config, nil
}

func cliRuntimeArgs(args []string) []string {
	known := map[string]bool{
		"kubeconfig": true, "port": true, "grpc-port": true, "grpc-tls-cert-file": true, "grpc-tls-key-file": true, "grpc-tls-client-ca-file": true, "grpc-reflection": true, "scan-interval": true, "scan-jitter": true, "event-driven-scanning": true, "event-queue-capacity": true, "event-debounce": true,
		"leader-election": true, "leader-election-namespace": true, "leader-election-id": true, "leader-election-identity": true, "namespace": true,
		"enable-aws-eks": true, "aws-region": true, "eks-cluster-name": true,
		"openai-provider": true, "openai-mode": true, "openai-wire-api": true, "openai-reasoning-effort": true, "openai-api-key": true, "openai-model": true, "openai-api-endpoint": true, "openai-endpoint-allowlist": true, "openai-organization": true, "openai-proxy-url": true, "openai-headers": true, "custom-headers": true,
		"harness-command": true, "webhook-url": true, "public-url": true, "require-api-token": true,
		"allowed-origins": true, "trusted-client-ip-header": true, "trusted-proxy-cidrs": true,
		"max-body-bytes": true, "requests-per-minute": true, "request-burst": true,
		"data-dir": true, "cache-dir": true, "cache-ttl": true, "cache-max-entries": true, "cache-max-value-bytes": true, "include-namespaces": true, "exclude-namespaces": true,
		"label-selector": true, "resource-kinds": true, "resource-names": true, "analyzers": true,
		"scan-concurrency": true, "scan-timeout": true, "scan-history-dir": true, "cluster-timezone": true,
		"database-url": true, "playbook-enabled": true, "playbook-learning-mode": true, "playbook-min-confidence": true,
		"playbook-allowed-actions": true, "playbook-allowed-namespaces": true, "playbook-allowed-kinds": true,
		"playbook-max-source-bytes": true, "playbook-max-step-count": true, "playbook-max-total-text-bytes": true,
		"playbook-max-sources": true, "playbook-max-steps": true,
	}
	result := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if equals := strings.IndexByte(name, '='); equals >= 0 {
			name = name[:equals]
		}
		if !known[name] {
			continue
		}
		result = append(result, arg)
		if !strings.Contains(arg, "=") && index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
			result = append(result, args[index+1])
			index++
		}
	}
	return result
}

func runScannerLoop(
	ctx context.Context,
	cfg *config.Config,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif *notifier.WebhookNotifier,
	srv *server.Server,
	readiness *startupReadiness,
) {
	runScannerLoopWithLeader(ctx, cfg, sc, tp, eng, notif, srv, readiness, nil)
}

func runScannerLoopWithLeader(
	ctx context.Context,
	cfg *config.Config,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif *notifier.WebhookNotifier,
	srv *server.Server,
	readiness *startupReadiness,
	client kubernetes.Interface,
) {
	var pNotif proposalCreationNotifier
	if notif != nil {
		pNotif = notif
	}
	runScannerLoopWithAutoInvestigator(ctx, cfg, sc, tp, eng, pNotif, srv, readiness, client, nil)
}

func runScannerLoopWithAutoInvestigator(
	ctx context.Context,
	cfg *config.Config,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif proposalCreationNotifier,
	srv *server.Server,
	readiness *startupReadiness,
	client kubernetes.Interface,
	autoInv *AutoInvestigator,
) {
	if cfg == nil || cfg.ScanInterval <= 0 || sc == nil || tp == nil || eng == nil || srv == nil || readiness == nil {
		return
	}
	var initialScan atomic.Bool
	runner, err := scheduler.New(scheduler.Options{
		Interval: cfg.ScanInterval,
		Jitter:   cfg.ScanJitter,
		Job: func(scanCtx context.Context) error {
			if initialScan.CompareAndSwap(false, true) {
				host, _ := os.Hostname()
				scanCtx = context.WithValue(scanCtx, startupKey{}, startupPod{leaderElectionNamespace(nil), host})
			}
			err := runSingleScanWithAutoInvestigator(scanCtx, cfg, sc, tp, eng, notif, srv, cfg.ScanPlan(), autoInv)
			readiness.MarkScanResult(err)
			if err != nil && scanCtx.Err() == nil {
				log.Printf("Scheduled scan failed: %s", sanitizeLog(cfg, err.Error()))
			}
			return nil
		},
	})
	if err != nil {
		log.Printf("Scheduled scanner disabled: %s", sanitizeLog(cfg, err.Error()))
		return
	}
	if cfg.LeaderElection && client == nil {
		log.Printf("Scheduled scanner disabled: Kubernetes client is required for leader election")
		return
	}
	runScheduledScans := func(scanCtx context.Context) error {
		return runScheduledScansWithTriggers(scanCtx, cfg, client, runner, sc, tp, eng, notif, srv, readiness, autoInv)
	}
	if !cfg.LeaderElection {
		if err := runScheduledScans(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Scheduled scanner stopped: %s", sanitizeLog(cfg, err.Error()))
		}
		return
	}
	namespace := leaderElectionNamespace(cfg)
	identity := strings.TrimSpace(cfg.LeaderElectionIdentity)
	if identity == "" {
		identity, _ = os.Hostname()
	}
	if identity == "" {
		identity = "sre-agent"
	}
	lease, err := scheduler.NewKubernetesLease(scheduler.LeaseOptions{
		Client:    client,
		Namespace: namespace,
		Name:      cfg.LeaderElectionID,
		Identity:  identity,
	})
	if err != nil {
		log.Printf("Leader election disabled: %s", sanitizeLog(cfg, err.Error()))
		return
	}
	if err := lease.Run(ctx, runScheduledScans); err != nil && ctx.Err() == nil {
		log.Printf("Leader election stopped: %s", sanitizeLog(cfg, err.Error()))
	}
}

func runScheduledScansWithTriggers(
	ctx context.Context,
	cfg *config.Config,
	client kubernetes.Interface,
	runner *scheduler.Runner,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif proposalCreationNotifier,
	srv *server.Server,
	readiness *startupReadiness,
	autoInv *AutoInvestigator,
) error {
	if cfg == nil || runner == nil {
		return scheduler.ErrJobRequired
	}
	if !cfg.EventDrivenScanning || client == nil {
		return runner.Run(ctx)
	}
	queueCapacity := cfg.EventQueueCapacity
	if queueCapacity <= 0 {
		queueCapacity = scheduler.DefaultTriggerQueueCapacity
	}
	debounce := cfg.EventDebounce
	if debounce < 0 {
		debounce = scheduler.DefaultTriggerDebounce
	}
	queue, err := scheduler.NewTriggerQueue(scheduler.TriggerQueueOptions{
		Capacity: queueCapacity,
		Debounce: debounce,
	})
	if err != nil {
		log.Printf("Event-triggered scanner disabled: %s", sanitizeLog(cfg, err.Error()))
		return runner.Run(ctx)
	}
	watchNamespace := ""
	if len(cfg.IncludeNamespaces) == 1 && len(cfg.ExcludeNamespaces) == 0 {
		watchNamespace = cfg.IncludeNamespaces[0]
	}
	source, err := scheduler.NewKubernetesTriggerSource(scheduler.KubernetesTriggerSourceOptions{
		Client: client,
		Sink:   queue,
		Filter: func(trigger scheduler.Trigger) bool {
			_, ok := scheduler.PlanForTrigger(cfg.ScanPlan(), trigger)
			return ok
		},
		Namespace: watchNamespace,
	})
	if err != nil {
		log.Printf("Event-triggered scanner disabled: %s", sanitizeLog(cfg, err.Error()))
		return runner.Run(ctx)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sourceDone := make(chan error, 1)
	go func() { sourceDone <- source.Run(runCtx) }()

	var recentTriggerMu sync.Mutex
	recentTriggerScans := make(map[string]time.Time)
	const minEventPlanCooldown = 60 * time.Second

	triggerJob := func(scanCtx context.Context, trigger scheduler.Trigger) error {
		plan, ok := scheduler.PlanForTrigger(cfg.ScanPlan(), trigger)
		if !ok {
			return nil
		}
		planKey := ""
		if cfg.EventDebounce > 0 {
			planKey = triggerPlanCooldownKey(plan)
			now := time.Now()
			recentTriggerMu.Lock()
			for k, seenAt := range recentTriggerScans {
				if now.Sub(seenAt) > 10*time.Minute {
					delete(recentTriggerScans, k)
				}
			}
			if last, seen := recentTriggerScans[planKey]; seen && now.Sub(last) < minEventPlanCooldown {
				recentTriggerMu.Unlock()
				return nil
			}
			recentTriggerScans[planKey] = now
			recentTriggerMu.Unlock()
			// Measure cooldown from scan completion so slow namespace scans don't immediately re-fire.
			defer func() {
				recentTriggerMu.Lock()
				recentTriggerScans[planKey] = time.Now()
				recentTriggerMu.Unlock()
			}()
		}
		err := runSingleScanWithAutoInvestigator(scanCtx, cfg, sc, tp, eng, notif, srv, plan, autoInv)
		readiness.MarkScanResult(err)
		if err != nil && scanCtx.Err() == nil {
			log.Printf("Event-triggered scan failed for %s/%s/%s: %s", sanitizeLog(cfg, trigger.Resource), sanitizeLog(cfg, trigger.Namespace), sanitizeLog(cfg, trigger.Name), sanitizeLog(cfg, err.Error()))
		}
		return err
	}
	periodicErr := runner.RunWithTriggers(runCtx, queue, triggerJob)
	cancel()
	<-sourceDone
	return periodicErr
}

func leaderElectionNamespace(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.LeaderElectionNamespace) != "" {
		return strings.TrimSpace(cfg.LeaderElectionNamespace)
	}
	if namespace := strings.TrimSpace(os.Getenv("POD_NAMESPACE")); namespace != "" {
		return namespace
	}
	if namespaceBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		if namespace := strings.TrimSpace(string(namespaceBytes)); namespace != "" {
			return namespace
		}
	}
	if cfg != nil {
		return strings.TrimSpace(cfg.Namespace)
	}
	return ""
}

func runSingleScan(
	ctx context.Context,
	cfg *config.Config,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif *notifier.WebhookNotifier,
	srv *server.Server,
) error {
	if cfg == nil {
		return fmt.Errorf("scan dependencies are unavailable")
	}
	return runSingleScanWithPlan(ctx, cfg, sc, tp, eng, notif, srv, cfg.ScanPlan())
}

func runSingleScanWithPlan(
	ctx context.Context,
	cfg *config.Config,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif *notifier.WebhookNotifier,
	srv *server.Server,
	plan scanplan.Plan,
) error {
	var pNotif proposalCreationNotifier
	if notif != nil {
		pNotif = notif
	}
	return runSingleScanWithAutoInvestigator(ctx, cfg, sc, tp, eng, pNotif, srv, plan, nil)
}

func runSingleScanWithAutoInvestigator(
	ctx context.Context,
	cfg *config.Config,
	sc server.Scanner,
	tp triage.TriageProvider,
	eng *remediation.Engine,
	notif proposalCreationNotifier,
	srv *server.Server,
	plan scanplan.Plan,
	autoInv *AutoInvestigator,
) error {
	if cfg == nil || sc == nil || tp == nil || eng == nil || srv == nil {
		return fmt.Errorf("scan dependencies are unavailable")
	}
	namespace := plan.NamespaceArgument()
	if namespace == "" {
		namespace = cfg.Namespace
	}
	log.Printf("Running proactive cluster scan (namespace: '%s')...", sanitizeLog(cfg, namespace))
	timeout := plan.Timeout
	if timeout <= 0 || timeout > scanplan.MaxScanTimeout {
		timeout = scanplan.DefaultScanTimeout
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	report, err := sc.ScanWithPlan(scanCtx, plan)
	if err != nil {
		log.Printf("Scanner encountered error: %s", sanitizeLog(cfg, err.Error()))
		return err
	}
	if report == nil {
		return fmt.Errorf("scanner returned an empty report")
	}
	issues := filterAlertableIssues(cfg, report.Issues)
	if webhookIssues := srv.ActiveWebhookIssues(); len(webhookIssues) > 0 {
		seen := make(map[string]bool, len(issues)+len(webhookIssues))
		for _, iss := range issues {
			if iss != nil {
				seen[iss.ID] = true
			}
		}
		for _, wIss := range webhookIssues {
			if wIss != nil && !isSolverSelfIssue(cfg, wIss) && !seen[wIss.ID] {
				seen[wIss.ID] = true
				issues = append(issues, wIss)
			}
		}
	}
	foldedIssues := scanner.FoldIssues(issues)

	if isFullBaseScanPlan(cfg, plan) && len(plan.Analyzers) > 0 {
		if analyzerAware, ok := sc.History().(scanner.ConfiguredAnalyzerHistoryStore); ok {
			if resolvedCount, recErr := analyzerAware.ReconcileConfiguredAnalyzers(plan.Analyzers); recErr != nil {
				log.Printf("Scan history disabled-analyzer reconciliation failed: %s", sanitizeLog(cfg, recErr.Error()))
			} else if resolvedCount > 0 {
				log.Printf("Scan history: resolved %d finding(s) from disabled analyzers.", resolvedCount)
			}
		}
	}

	srv.UpdateScanResults(issues)
	log.Printf("Scan complete: %d anomalies detected in cluster (%d folded).", len(issues), len(foldedIssues))

	if isFullBaseScanPlan(cfg, plan) {
		reconcileResolvedProposalsAndPRs(scanCtx, cfg, eng, autoInv, issues)
	}

	// Diagnose the serious findings before their alerts go out, so that the
	// alerts carry an analysis. See alert_triage.go.
	alertmanager := srv.Alertmanager()
	alertableIssues := startupDispatch(scanCtx, filterAlertableIssues(cfg, foldedIssues))
	preAlert := startAlertTriage(scanCtx, cfg, alertmanager, tp, alertableIssues)
	defer preAlert.wait()
	preAlert.settle(scanCtx)
	routine := routineProvider(cfg, tp)

	diagnoses := preAlert.diagnoses()
	actionable := actionableFindings(cfg, alertableIssues, diagnoses, eng)
	if amErr := alertmanager.SyncFoldedIssues(scanCtx, actionable, diagnoses, isFullBaseScanPlan(cfg, plan)); amErr != nil {
		log.Printf("Alertmanager notification sync failed: %s", sanitizeLog(cfg, amErr.Error()))
	}

	previous, err := eng.ListProposalsWithError()
	if err != nil {
		return fmt.Errorf("proposal state unavailable")
	}
	known := make(map[string]bool, len(previous)*3)
	for _, proposal := range previous {
		known[proposal.ID] = true
		if proposal.IssueID != "" {
			known["issue:"+proposal.IssueID] = true
		}
		if proposal.Diagnosis != nil {
			known[fmt.Sprintf("target:%s/%s/%s/%s", proposal.Namespace, proposal.Kind, proposal.Name, proposal.Diagnosis.ActionType)] = true
		}
	}

	var historyEntries []scanner.HistoryEntry
	if autoInv != nil {
		historyEntries = autoInv.LoadHistoryEntries()
	}

	for _, issue := range actionable {
		// An in-flight diagnosis can finish after the dispatch deadline.
		diag, analyzed, diagErr := preAlert.result(scanCtx, issue)
		if (diagErr == nil && diag.IsNoise()) || autoInv.knownNoise(issue) {
			continue
		}
		if eng.IsIssueSuppressed(issue) || isSolverSelfIssue(cfg, issue) {
			continue
		}
		sanitizedIssue := providerIssue(cfg, issue)
		var resolver playbookResolver
		if service := srv.PlaybookService(); service != nil {
			resolver = service
		}
		handled, proposal, resolveErr := resolveScanPlaybook(scanCtx, cfg, resolver, sanitizedIssue)
		if handled {
			if resolveErr != nil {
				log.Printf("Playbook resolution unavailable or blocked for issue %s", sanitizeLog(cfg, issue.ID))
			}
			if proposal == nil {
				continue
			}
		} else if autoInv != nil && autoInv.ShouldManageIssue(issue) {
			// Gate proposal creation & Bark notifications behind Phase 1 AI
			// sandbox investigation so users only see verified concrete plans.
			autoInv.ConsiderIssue(sanitizedIssue, previous, historyEntries, known)
			continue
		} else {
			// Pre-alert triage has diagnosed, or is diagnosing, the serious
			// findings. The rest are routine.
			err := diagErr
			if !analyzed {
				if diag, err = routine.Diagnose(scanCtx, sanitizedIssue); err != nil {
					log.Printf("Triage failed for issue %s: %s", sanitizeLog(cfg, issue.ID), sanitizeLog(cfg, err.Error()))
				}
			}
			if err != nil || diag == nil || diag.IsNoise() {
				continue
			}
			// Only generate pending remediation proposals for actionable remediations
			// (BumpVersion, UpgradeApp, DeletePod, Restart, Scale, Cordon) or critical severity.
			// Informational findings remain accessible under the Cluster Anomalies tab.
			if diag.ActionType == triage.ActionManual && issue.Severity != scanner.SeverityCritical {
				continue
			}
			proposal = eng.CreateProposal(issue, diag)
		}
		if proposal == nil {
			log.Printf("Proposal creation rejected for issue %s", sanitizeLog(cfg, issue.ID))
			continue
		}
		log.Printf("Proposal %s created for %s/%s (Action: %s, Status: %s)",
			sanitizeLog(cfg, proposal.ID), sanitizeLog(cfg, proposal.Kind), sanitizeLog(cfg, proposal.Name), sanitizeLog(cfg, string(proposal.Diagnosis.ActionType)), sanitizeLog(cfg, string(proposal.Status)))

		// Dispatch notification with approval link (strictly once per proposal/issue)
		if notif == nil || eng.AlreadyNotifiedForIssueOrPR(proposal) {
			continue
		}
		if err := notifyNewProposal(scanCtx, notif, proposal, known); err != nil {
			log.Printf("Failed to dispatch notification for proposal %s: %s", sanitizeLog(cfg, proposal.ID), sanitizeLog(cfg, err.Error()))
		} else {
			_ = eng.MarkNotified(proposal.ID)
		}
	}
	return nil
}

func triggerPlanCooldownKey(plan scanplan.Plan) string {
	if len(plan.IncludeNamespaces) > 0 {
		return "ns:" + strings.Join(plan.IncludeNamespaces, ",")
	}
	return strings.Join(plan.Kinds, ",") + "|" + strings.Join(plan.Analyzers, ",")
}

func isFullBaseScanPlan(cfg *config.Config, plan scanplan.Plan) bool {
	if cfg == nil {
		return false
	}
	base := cfg.ScanPlan()
	return stringsEqualSlice(plan.IncludeNamespaces, base.IncludeNamespaces) &&
		stringsEqualSlice(plan.ExcludeNamespaces, base.ExcludeNamespaces) &&
		stringsEqualSlice(plan.Kinds, base.Kinds) &&
		stringsEqualSlice(plan.Names, base.Names) &&
		stringsEqualSlice(plan.Analyzers, base.Analyzers) &&
		strings.TrimSpace(plan.LabelSelector) == strings.TrimSpace(base.LabelSelector)
}

func stringsEqualSlice(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func providerProfileFromConfig(cfg *config.Config) triage.ProviderProfile {
	if cfg == nil {
		return triage.ProviderProfile{}
	}
	return triage.ProviderProfile{
		EndpointAllowlist: append([]string(nil), cfg.OpenAIEndpointAllowlist...),
		Provider:          cfg.OpenAIProvider,
		Mode:              triage.ProviderMode(strings.TrimSpace(cfg.OpenAIMode)),
		WireAPI:           triage.WireAPI(strings.TrimSpace(cfg.OpenAIWireAPI)),
		ReasoningEffort:   cfg.OpenAIReasoningEffort,
		Model:             cfg.OpenAIModel,
		Endpoint:          cfg.OpenAIAPIEndpoint,
		Organization:      cfg.OpenAIOrganization,
		ProxyURL:          cfg.OpenAIProxyURL,
		APIKey:            cfg.OpenAIAPIKey,
		AWSRegion:         cfg.AWSRegion,
		Command:           cfg.HarnessCommand,
		SecretValues:      providerSecretValues(cfg),
	}
}

func buildTriageProvider(cfg *config.Config, observers ...cache.OperationObserver) (triage.TriageProvider, error) {
	if cfg == nil {
		return nil, triage.ErrProviderValidation
	}
	profile := providerProfileFromConfig(cfg)
	customHeaders, err := parseProviderHeaders(cfg.OpenAIHeaders)
	if err != nil {
		return nil, err
	}
	profile.CustomHeaders = customHeaders
	providerName := strings.ToLower(strings.TrimSpace(cfg.OpenAIProvider))
	if strings.TrimSpace(cfg.OpenAIAPIKey) == "" {
		switch providerName {
		case "claude", "anthropic", "codex", "openai", "deepseek", "groq":
			log.Printf("Notice: no API key provided for '%s'; using the internal deterministic SRE rule engine.", sanitizeLog(cfg, providerName))
			return configureTriageCache(cfg, triage.NewRuleBasedProvider(providerSecretValues(cfg)...), observers...)
		case "harness":
			if strings.TrimSpace(cfg.HarnessCommand) == "" {
				log.Printf("Notice: no harness command provided; using the internal deterministic SRE rule engine.")
				return configureTriageCache(cfg, triage.NewRuleBasedProvider(providerSecretValues(cfg)...), observers...)
			}
		}
	}
	provider, err := triage.NewProviderFromProfileWithAWS(profile, triage.AWSProviderOptions{Region: cfg.AWSRegion})
	if err != nil {
		return nil, err
	}
	if normalized, normalizeErr := profile.Normalize(); normalizeErr == nil {
		if normalized.Mode == triage.ProviderModeRemote && strings.TrimSpace(normalized.APIKey) == "" {
			log.Printf("Notice: provider '%s' has no API key; using its configured unauthenticated mode or returning provider errors.", sanitizeLog(cfg, normalized.Provider))
		}
		if normalized.ReasoningEffort != "" && (normalized.Provider != "openai" || normalized.WireAPI != triage.WireAPIResponses) {
			log.Printf("Notice: reasoning effort '%s' is not sent; it applies to the openai/codex provider on the responses wire API only.", sanitizeLog(cfg, normalized.ReasoningEffort))
		}
	}
	return configureTriageCache(cfg, provider, observers...)
}

const maxProviderHeaderSpecs = 64

func parseProviderHeaders(values []string) (http.Header, error) {
	if len(values) > maxProviderHeaderSpecs {
		return nil, triage.ErrProviderValidation
	}
	headers := make(http.Header)
	for _, raw := range values {
		key, value, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok || strings.TrimSpace(key) == "" {
			return nil, triage.ErrProviderValidation
		}
		headers.Add(strings.TrimSpace(key), strings.TrimSpace(value))
	}
	if len(headers) == 0 {
		return nil, nil
	}
	// Reuse the provider's maintained header policy, including forbidden
	// hop-by-hop fields and CRLF/size checks.
	if err := (triage.ProviderProfile{
		Provider:      "noop",
		Mode:          triage.ProviderModeNoOp,
		CustomHeaders: headers,
	}).Validate(); err != nil {
		return nil, triage.ErrProviderValidation
	}
	return headers, nil
}

func configureTriageCache(cfg *config.Config, provider triage.TriageProvider, observers ...cache.OperationObserver) (triage.TriageProvider, error) {
	if cfg == nil || provider == nil {
		return provider, nil
	}
	directory := strings.TrimSpace(cfg.CacheDir)
	key := strings.TrimSpace(cfg.CacheEncryptionKey)
	if directory == "" && key == "" {
		return provider, nil
	}
	if directory == "" || key == "" {
		return nil, errors.New("SRE_CACHE_DIR and SRE_CACHE_ENCRYPTION_KEY must both be configured to enable provider-result caching")
	}
	fileCache, err := cache.NewFileCache(directory, []byte(key),
		cache.WithDefaultTTL(cfg.CacheTTL),
		cache.WithMaxEntries(cfg.CacheMaxEntries),
		cache.WithMaxValueBytes(cfg.CacheMaxValueBytes),
	)
	if err != nil {
		return nil, fmt.Errorf("initialize provider-result cache: %w", err)
	}
	var resultCache cache.Cache = fileCache
	for _, observer := range observers {
		if observer != nil {
			resultCache = cache.NewObservedCache(resultCache, observer)
			break
		}
	}
	return triage.NewCachedProvider(provider, resultCache,
		triage.WithCachedProviderModel(cfg.OpenAIModel),
		triage.WithCachedProviderEndpoint(cfg.OpenAIAPIEndpoint),
		triage.WithCachedProviderSecrets(providerSecretValues(cfg)...),
	)
}

func sanitizeLog(cfg *config.Config, message string) string {
	if cfg == nil {
		return sanitizer.DefaultRedactor().SafeLogValue(message)
	}
	return sanitizer.RedactorForSecrets(providerSecretValues(cfg)...).SafeLogValue(message)
}

func providerSecretValues(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	values := []string{
		cfg.OpenAIAPIKey,
		cfg.OpenAIProxyURL,
		cfg.AgentSolverEgressProxyURL,
		cfg.AlertmanagerURL,
		cfg.APIToken,
		cfg.OIDCClientSecret,
		cfg.WebhookURL,
		cfg.CacheEncryptionKey,
		cfg.DatabaseURL,
		cfg.AgentSolverGitOpsToken,
		cfg.GitHubAppPrivateKey,
		cfg.AlertmanagerWebhookSecret,
		cfg.BarkEncryptionKey,
		cfg.BarkEncryptionIV,
		os.Getenv("SRE_FALCO_WEBHOOK_SECRET"),
		os.Getenv("SRE_MAINTENANCE_GITOPS_TOKEN"),
		os.Getenv("SRE_GITOPS_TOKEN"),
		os.Getenv("GITOPS_TOKEN"),
		os.Getenv("GITHUB_TOKEN"),
		os.Getenv("SRE_MAINTENANCE_CLUSTER_STATUS_TOKEN"),
	}
	values = append(values, notifier.ExtractBarkURLSecrets(cfg.BarkURL)...)
	for _, k := range cfg.BarkDeviceKeys {
		if strings.TrimSpace(k) != "" {
			values = append(values, k)
		}
	}
	values = append(values, urlSecretVariants(cfg.OpenAIProxyURL)...)
	values = append(values, urlSecretVariants(cfg.AgentSolverEgressProxyURL)...)
	values = append(values, urlSecretVariants(cfg.AlertmanagerURL)...)
	values = append(values, urlSecretVariants(cfg.WebhookURL)...)
	values = append(values, urlSecretVariants(cfg.DatabaseURL)...)
	values = append(values, urlSecretVariants(cfg.BarkProxyURL)...)
	for _, raw := range cfg.OpenAIHeaders {
		if _, value, ok := strings.Cut(raw, ":"); ok {
			values = append(values, strings.TrimSpace(value))
		}
	}
	return values
}

func urlSecretVariants(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	var values []string
	if parsed.User != nil {
		userInfo := parsed.User.String()
		if userInfo != "" {
			values = append(values, userInfo)
		}
		username := parsed.User.Username()
		password, hasPassword := parsed.User.Password()
		if username != "" && hasPassword {
			values = append(values, username+":"+password)
		}
		if hasPassword {
			values = append(values, password)
		}
	}
	for _, segment := range strings.Split(parsed.EscapedPath(), "/") {
		segment = strings.TrimSpace(segment)
		if len(segment) >= 8 {
			values = append(values, segment)
		}
	}
	for _, items := range parsed.Query() {
		for _, item := range items {
			if len(item) >= 8 {
				values = append(values, item)
			}
		}
	}
	return values
}

func buildKubeClient(kubeconfigPath string) (kubernetes.Interface, error) {
	client, _, err := buildKubeClients(kubeconfigPath)
	return client, err
}

func buildKubeClients(kubeconfigPath string) (kubernetes.Interface, *rest.Config, error) {
	k8sCfg, err := buildKubeRESTConfig(kubeconfigPath)
	if err != nil {
		return nil, nil, err
	}
	client, err := kubernetes.NewForConfig(k8sCfg)
	if err != nil {
		return nil, nil, err
	}
	return client, k8sCfg, nil
}

func buildKubeRESTConfig(kubeconfigPath string) (*rest.Config, error) {
	var k8sCfg *rest.Config
	var err error

	if kubeconfigPath != "" {
		k8sCfg, err = clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	} else {
		k8sCfg, err = rest.InClusterConfig()
		if err != nil {
			// Fallback to default kubeconfig path if outside cluster
			home, _ := os.UserHomeDir()
			defaultKubeconfig := home + "/.kube/config"
			if _, statErr := os.Stat(defaultKubeconfig); statErr == nil {
				k8sCfg, err = clientcmd.BuildConfigFromFlags("", defaultKubeconfig)
			}
		}
	}

	if err != nil {
		return nil, err
	}

	k8sCfg.Timeout = 10 * time.Second
	k8sCfg.QPS = 50
	k8sCfg.Burst = 100
	return k8sCfg, nil
}

// The scan is serialized by the scheduler; the durable proposal IDs survive restarts.
// Transport retries stay within the notifier. Durable delivery is handled by the orchestrator outbox.
type proposalCreationNotifier interface {
	NotifyProposalCreated(context.Context, *remediation.Proposal) error
}

var (
	recentNotificationsMu sync.Mutex
	recentNotifications   = make(map[string]time.Time)
)

func notifyNewProposal(ctx context.Context, notifier proposalCreationNotifier, proposal *remediation.Proposal, known map[string]bool) error {
	if proposal == nil {
		return nil
	}
	if proposal.NotifiedAt != nil && !proposal.NotifiedAt.IsZero() {
		return nil
	}
	targetKey := ""
	if proposal.Diagnosis != nil {
		targetKey = fmt.Sprintf("target:%s/%s/%s/%s", proposal.Namespace, proposal.Kind, proposal.Name, proposal.Diagnosis.ActionType)
	}
	ctrlCatKey := ""
	if proposal.ControllerKey != "" && proposal.Category != "" {
		ctrlCatKey = "ctrlcat:" + proposal.ControllerKey + "|" + proposal.Category
	}
	issueKey := "issue:" + proposal.IssueID
	if known[proposal.ID] || (proposal.IssueID != "" && known[issueKey]) || (targetKey != "" && known[targetKey]) || (ctrlCatKey != "" && known[ctrlCatKey]) {
		return nil
	}

	recentNotificationsMu.Lock()
	now := time.Now()
	for k, t := range recentNotifications {
		if now.Sub(t) > 24*time.Hour {
			delete(recentNotifications, k)
		}
	}
	if targetKey != "" && now.Sub(recentNotifications[targetKey]) < 24*time.Hour {
		recentNotificationsMu.Unlock()
		return nil
	}
	if ctrlCatKey != "" && now.Sub(recentNotifications[ctrlCatKey]) < 24*time.Hour {
		recentNotificationsMu.Unlock()
		return nil
	}
	if proposal.IssueID != "" && now.Sub(recentNotifications[issueKey]) < 24*time.Hour {
		recentNotificationsMu.Unlock()
		return nil
	}
	if targetKey != "" {
		recentNotifications[targetKey] = now
	}
	if ctrlCatKey != "" {
		recentNotifications[ctrlCatKey] = now
	}
	if proposal.IssueID != "" {
		recentNotifications[issueKey] = now
	}
	recentNotificationsMu.Unlock()

	known[proposal.ID] = true
	if proposal.IssueID != "" {
		known[issueKey] = true
	}
	if targetKey != "" {
		known[targetKey] = true
	}
	return notifier.NotifyProposalCreated(ctx, proposal)
}
