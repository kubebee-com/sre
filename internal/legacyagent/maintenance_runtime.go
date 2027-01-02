package legacyagent

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"k8s.io/client-go/kubernetes"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/config"
	"github.com/kubebee-com/sre/pkg/maintenance"
	maintkube "github.com/kubebee-com/sre/pkg/maintenance/kube"
)

func buildMaintenanceService(cfg *config.Config, k8sClient kubernetes.Interface) *maintenance.Service {
	return buildMaintenanceServiceWithHTTPClient(cfg, k8sClient, nil)
}

func buildMaintenanceServiceWithHTTPClient(cfg *config.Config, k8sClient kubernetes.Interface, httpClient *http.Client) *maintenance.Service {
	var clusterProvider maintenance.ClusterStatusProvider
	if k8sClient != nil {
		collector, err := maintkube.NewCollector(k8sClient, maintkube.Options{
			KuredNamespace:    strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_KURED_NAMESPACE")),
			KuredDaemonSet:    strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_KURED_DAEMONSET")),
			VaultNamespace:    strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_VAULT_NAMESPACE")),
			LonghornNamespace: strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_LONGHORN_NAMESPACE")),
		})
		if err != nil {
			log.Printf("Warning: Auto-Maintenance Kubernetes collector unavailable: %s", sanitizeLog(cfg, err.Error()))
		} else {
			clusterProvider = collector
		}
	}

	mCfg := resolveMaintenanceConfig(cfg)
	hasGitOpsCreds := mCfg.Token != "" ||
		(mCfg.GitHubAppID != "" && mCfg.GitHubAppInstallationID != "" && mCfg.GitHubAppPrivateKey != "")
	if mCfg.RepoURL != "" && !hasGitOpsCreds {
		log.Printf("Warning: Auto-Maintenance GitOps repository configured without credentials; running in read-only status mode")
		clearGitOpsConfig(&mCfg)
	}

	if err := mCfg.Validate(); err != nil {
		sanitizeInvalidMaintenanceConfig(cfg, &mCfg)
	}

	if clusterProvider == nil && mCfg.RepoURL == "" && mCfg.AlertmanagerURL == "" && mCfg.K3sReleaseURL == "" && mCfg.ClusterStatusURL == "" {
		return nil
	}

	if err := mCfg.Validate(); err != nil {
		log.Printf("Warning: Auto-Maintenance configuration invalid (%s); failing closed on external integrations", sanitizeLog(cfg, err.Error()))
		if clusterProvider == nil {
			return nil
		}
		fallbackSvc, fallbackErr := maintenance.NewServiceFromConfig(maintenance.Config{}, clusterProvider, httpClient)
		if fallbackErr != nil {
			return nil
		}
		return fallbackSvc
	}

	svc, err := maintenance.NewServiceFromConfig(mCfg, clusterProvider, httpClient)
	if err != nil {
		log.Printf("Warning: Auto-Maintenance GitOps initialization failed (%s); falling back to read-only status mode", sanitizeLog(cfg, err.Error()))
		clearGitOpsConfig(&mCfg)
		if clusterProvider == nil && mCfg.AlertmanagerURL == "" && mCfg.K3sReleaseURL == "" && mCfg.ClusterStatusURL == "" {
			return nil
		}
		svc, err = maintenance.NewServiceFromConfig(mCfg, clusterProvider, httpClient)
		if err != nil {
			log.Printf("Warning: Auto-Maintenance service disabled: %s", sanitizeLog(cfg, err.Error()))
			return nil
		}
	}

	log.Printf("Startup: Auto-Maintenance service enabled (k8s_collector=%t, alertmanager=%t, gitops=%t, k3s_releases=%t)",
		svc.Cluster != nil, svc.Alerts != nil, svc.GitOps != nil, svc.Releases != nil)
	return svc
}

func clearGitOpsConfig(mCfg *maintenance.Config) {
	if mCfg == nil {
		return
	}
	mCfg.RepoURL = ""
	mCfg.APIBaseURL = ""
	mCfg.BaseBranch = ""
	mCfg.BranchPrefix = ""
	mCfg.ConfigPath = ""
	mCfg.Token = ""
	mCfg.GitHubAppID = ""
	mCfg.GitHubAppInstallationID = ""
	mCfg.GitHubAppPrivateKey = ""
}

func sanitizeInvalidMaintenanceConfig(cfg *config.Config, mCfg *maintenance.Config) {
	if mCfg == nil {
		return
	}
	gitOpsProbe := maintenance.Config{
		RepoURL:      mCfg.RepoURL,
		APIBaseURL:   mCfg.APIBaseURL,
		BaseBranch:   mCfg.BaseBranch,
		BranchPrefix: mCfg.BranchPrefix,
		ConfigPath:   mCfg.ConfigPath,
	}
	if err := gitOpsProbe.Validate(); err != nil {
		log.Printf("Warning: Auto-Maintenance GitOps configuration invalid (%s); failing closed on GitOps writes", sanitizeLog(cfg, err.Error()))
		clearGitOpsConfig(mCfg)
	}
	if mCfg.AlertmanagerURL != "" {
		if err := (maintenance.Config{AlertmanagerURL: mCfg.AlertmanagerURL}).Validate(); err != nil {
			log.Printf("Warning: Auto-Maintenance Alertmanager URL invalid (%s); disabling Alertmanager feed", sanitizeLog(cfg, err.Error()))
			mCfg.AlertmanagerURL = ""
		}
	}
	if mCfg.K3sReleaseURL != "" || mCfg.K3sReleaseBaseURL != "" {
		if err := (maintenance.Config{
			K3sReleaseURL:     mCfg.K3sReleaseURL,
			K3sReleaseBaseURL: mCfg.K3sReleaseBaseURL,
		}).Validate(); err != nil {
			log.Printf("Warning: Auto-Maintenance K3s release feed URL invalid (%s); disabling K3s release lookup", sanitizeLog(cfg, err.Error()))
			mCfg.K3sReleaseURL = ""
			mCfg.K3sReleaseBaseURL = ""
		}
	}
	if mCfg.ClusterStatusURL != "" {
		if err := (maintenance.Config{ClusterStatusURL: mCfg.ClusterStatusURL}).Validate(); err != nil {
			log.Printf("Warning: Auto-Maintenance cluster status URL invalid (%s); disabling remote status feed", sanitizeLog(cfg, err.Error()))
			mCfg.ClusterStatusURL = ""
			mCfg.ClusterStatusToken = ""
		}
	}
}

func resolveMaintenanceConfig(cfg *config.Config) maintenance.Config {
	var (
		solverRepoURL      string
		solverBaseBranch   string
		solverBranchPrefix string
		solverToken        string
		solverAlertURL     string
		alertmanagerURL    string
		ghAppID            string
		ghAppInstallID     string
		ghAppPrivateKey    string
	)
	if cfg != nil {
		solverRepoURL = strings.TrimSpace(cfg.AgentSolverGitOpsRepo)
		solverBaseBranch = strings.TrimSpace(cfg.AgentSolverGitOpsBaseBranch)
		solverBranchPrefix = strings.TrimSpace(cfg.AgentSolverGitOpsBranchPrefix)
		solverToken = strings.TrimSpace(cfg.AgentSolverGitOpsToken)
		solverAlertURL = strings.TrimSpace(cfg.AgentSolverAlertmanagerURL)
		alertmanagerURL = strings.TrimSpace(cfg.AlertmanagerURL)
		ghAppID = strings.TrimSpace(cfg.GitHubAppID)
		ghAppInstallID = strings.TrimSpace(cfg.GitHubAppInstallationID)
		ghAppPrivateKey = strings.TrimSpace(cfg.GitHubAppPrivateKey)

		if solverRepoURL == "" && strings.TrimSpace(cfg.AgentSolverReposJSON) != "" {
			if repos, err := agentharness.ParseGitRepoConfigs(cfg.AgentSolverReposJSON); err == nil && len(repos) > 0 {
				chosen := repos[0]
				for _, r := range repos {
					if r.Default {
						chosen = r
						break
					}
				}
				solverRepoURL = strings.TrimSpace(chosen.URL)
				if b := strings.TrimSpace(chosen.BaseBranch); b != "" && strings.TrimSpace(os.Getenv("SRE_AGENT_SOLVER_GITOPS_BASE_BRANCH")) == "" {
					solverBaseBranch = b
				}
				if p := strings.TrimSpace(chosen.BranchPrefix); p != "" && strings.TrimSpace(os.Getenv("SRE_AGENT_SOLVER_GITOPS_BRANCH_PREFIX")) == "" {
					solverBranchPrefix = p
				}
			}
		}
	}

	prDraft := false
	if rawDraft := strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_PR_DRAFT")); rawDraft != "" {
		if parsed, err := strconv.ParseBool(rawDraft); err == nil {
			prDraft = parsed
		}
	}

	return maintenance.Config{
		RepoURL: firstNonEmptyTrimmed(
			os.Getenv("SRE_MAINTENANCE_GITOPS_REPO_URL"),
			os.Getenv("SRE_GITOPS_REPO_URL"),
			solverRepoURL,
		),
		APIBaseURL: strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_GITOPS_API_BASE_URL")),
		BaseBranch: firstNonEmptyTrimmed(
			os.Getenv("SRE_MAINTENANCE_GITOPS_BASE_BRANCH"),
			solverBaseBranch,
		),
		BranchPrefix: firstNonEmptyTrimmed(
			os.Getenv("SRE_MAINTENANCE_GITOPS_BRANCH_PREFIX"),
			solverBranchPrefix,
		),
		ConfigPath:              strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_CONFIG_PATH")),
		PRDraft:                 prDraft,
		GitHubAppID:             firstNonEmptyTrimmed(ghAppID, os.Getenv("SRE_GITHUB_APP_ID")),
		GitHubAppInstallationID: firstNonEmptyTrimmed(ghAppInstallID, os.Getenv("SRE_GITHUB_APP_INSTALLATION_ID")),
		GitHubAppPrivateKey:     firstNonEmptyTrimmed(ghAppPrivateKey, os.Getenv("SRE_GITHUB_APP_PRIVATE_KEY")),
		Token: firstNonEmptyTrimmed(
			os.Getenv("SRE_MAINTENANCE_GITOPS_TOKEN"),
			os.Getenv("SRE_GITOPS_TOKEN"),
			solverToken,
			os.Getenv("GITOPS_TOKEN"),
			os.Getenv("GITHUB_TOKEN"),
		),
		AlertmanagerURL: firstNonEmptyTrimmed(
			os.Getenv("SRE_MAINTENANCE_ALERTMANAGER_URL"),
			solverAlertURL,
			alertmanagerURL,
			os.Getenv("SRE_ALERTMANAGER_URL"),
		),
		K3sReleaseURL:      strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_K3S_RELEASE_URL")),
		K3sReleaseBaseURL:  strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_K3S_RELEASE_BASE_URL")),
		ClusterStatusURL:   strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_CLUSTER_STATUS_URL")),
		ClusterStatusToken: strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_CLUSTER_STATUS_TOKEN")),
	}
}

func firstNonEmptyTrimmed(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
