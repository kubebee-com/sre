package maintenance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/incident"
)

const maxUpdateSettingsBodyBytes = 65536

var (
	// ErrInvalidRequest indicates a malformed or disallowed JSON request payload.
	ErrInvalidRequest = errors.New("invalid maintenance request payload")
	// ErrRequestTooLarge indicates the JSON request payload exceeds the size limit.
	ErrRequestTooLarge = errors.New("maintenance request payload too large")
)

// DecodeUpdateSettingsRequest decodes a POST /api/v1/maintenance/settings body
// strictly, accepting either an enveloped UpdateSettingsRequest or a direct
// Settings object while rejecting duplicate keys, trailing data, and unknown fields.
func DecodeUpdateSettingsRequest(body io.Reader) (UpdateSettingsRequest, error) {
	if body == nil {
		return UpdateSettingsRequest{}, ErrInvalidRequest
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxUpdateSettingsBodyBytes+1))
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return UpdateSettingsRequest{}, ErrRequestTooLarge
		}
		return UpdateSettingsRequest{}, ErrInvalidRequest
	}
	if len(raw) > maxUpdateSettingsBodyBytes {
		return UpdateSettingsRequest{}, ErrRequestTooLarge
	}
	canonical, err := incident.CanonicalObject(raw)
	if err != nil {
		return UpdateSettingsRequest{}, ErrInvalidRequest
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &top); err != nil {
		return UpdateSettingsRequest{}, ErrInvalidRequest
	}

	if _, hasEnvelope := top["settings"]; hasEnvelope {
		var wrapped UpdateSettingsRequest
		d := json.NewDecoder(bytes.NewReader(canonical))
		d.DisallowUnknownFields()
		if err := d.Decode(&wrapped); err != nil {
			return UpdateSettingsRequest{}, ErrInvalidRequest
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return UpdateSettingsRequest{}, ErrInvalidRequest
		}
		return wrapped, nil
	}

	var direct Settings
	d := json.NewDecoder(bytes.NewReader(canonical))
	d.DisallowUnknownFields()
	if err := d.Decode(&direct); err != nil {
		return UpdateSettingsRequest{}, ErrInvalidRequest
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return UpdateSettingsRequest{}, ErrInvalidRequest
	}
	return UpdateSettingsRequest{Settings: direct}, nil
}

// SettingsSourceInfo describes where settings were loaded from and any active PR.
type SettingsSourceInfo struct {
	Configured           bool             `json:"configured"`
	RepoURL              string           `json:"repo_url,omitempty"`
	BaseBranch           string           `json:"base_branch,omitempty"`
	FilePath             string           `json:"file_path"`
	FileSHA              string           `json:"file_sha,omitempty"`
	ConfiguredK3sVersion string           `json:"configured_k3s_version,omitempty"`
	OpenPR               *PullRequestInfo `json:"open_pr"`
}

// SettingsResponse is the canonical payload for GET /api/v1/maintenance/settings.
type SettingsResponse struct {
	Settings Settings           `json:"settings"`
	Defaults Settings           `json:"defaults"`
	Schema   SchemaMetadata     `json:"schema"`
	Source   SettingsSourceInfo `json:"source"`
}

// UpdateSettingsRequest is accepted by POST /api/v1/maintenance/settings.
type UpdateSettingsRequest struct {
	Settings      Settings `json:"settings"`
	CommitMessage string   `json:"commit_message,omitempty"`
	DryRun        bool     `json:"dry_run,omitempty"`
}

// UpdateSettingsResponse is returned by POST /api/v1/maintenance/settings.
type UpdateSettingsResponse struct {
	DryRun     bool             `json:"dry_run"`
	Changed    bool             `json:"changed"`
	FilePath   string           `json:"file_path"`
	BaseBranch string           `json:"base_branch"`
	Branch     string           `json:"branch"`
	Settings   Settings         `json:"settings"`
	Diff       string           `json:"diff"`
	Summary    string           `json:"summary"`
	PR         *PullRequestInfo `json:"pr"`
}

// Service coordinates read-only cluster maintenance status collection and
// GitOps pull-request workflows for Auto-Maintenance settings.
type Service struct {
	Config   Config
	GitOps   GitOpsClient
	Cluster  ClusterStatusProvider
	Alerts   AlertProvider
	Releases K3sReleaseProvider
	Now      func() time.Time
}

// NewServiceFromEnv merges optional deployment Config with standard
// SRE_MAINTENANCE_* / SRE_GITOPS_* environment variables and builds a Service.
// Returns (nil, nil) when no maintenance configuration is present.
func NewServiceFromEnv(base *Config, cluster ClusterStatusProvider, httpClient *http.Client) (*Service, error) {
	var effective Config
	configured := base != nil || cluster != nil
	if base != nil {
		effective = *base
	}
	applyEnv := func(dst *string, envKey string) {
		if *dst == "" {
			if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
				*dst = v
				configured = true
			}
		}
	}
	applyEnv(&effective.RepoURL, "SRE_MAINTENANCE_GITOPS_REPO_URL")
	applyEnv(&effective.RepoURL, "SRE_GITOPS_REPO_URL")
	applyEnv(&effective.APIBaseURL, "SRE_MAINTENANCE_GITOPS_API_BASE_URL")
	applyEnv(&effective.BaseBranch, "SRE_MAINTENANCE_GITOPS_BASE_BRANCH")
	applyEnv(&effective.BranchPrefix, "SRE_MAINTENANCE_GITOPS_BRANCH_PREFIX")
	applyEnv(&effective.ConfigPath, "SRE_MAINTENANCE_CONFIG_PATH")
	applyEnv(&effective.GitHubAppID, "SRE_GITHUB_APP_ID")
	applyEnv(&effective.GitHubAppInstallationID, "SRE_GITHUB_APP_INSTALLATION_ID")
	applyEnv(&effective.AlertmanagerURL, "SRE_MAINTENANCE_ALERTMANAGER_URL")
	applyEnv(&effective.K3sReleaseURL, "SRE_MAINTENANCE_K3S_RELEASE_URL")
	applyEnv(&effective.K3sReleaseBaseURL, "SRE_MAINTENANCE_K3S_RELEASE_BASE_URL")
	applyEnv(&effective.ClusterStatusURL, "SRE_MAINTENANCE_CLUSTER_STATUS_URL")
	if effective.Token == "" && effective.TokenEnv == "" {
		if v := strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_GITOPS_TOKEN")); v != "" {
			effective.Token = v
		} else {
			effective.Token = strings.TrimSpace(os.Getenv("SRE_GITOPS_TOKEN"))
		}
	}
	if effective.GitHubAppPrivateKey == "" && effective.GitHubAppPrivateKeyEnv == "" {
		effective.GitHubAppPrivateKey = strings.TrimSpace(os.Getenv("SRE_GITHUB_APP_PRIVATE_KEY"))
	}
	if effective.ClusterStatusToken == "" && effective.ClusterStatusTokenEnv == "" {
		effective.ClusterStatusToken = strings.TrimSpace(os.Getenv("SRE_MAINTENANCE_CLUSTER_STATUS_TOKEN"))
	}
	if !configured {
		return nil, nil
	}
	if err := effective.Validate(); err != nil {
		return nil, err
	}
	return NewServiceFromConfig(effective, cluster, httpClient)
}

// NewServiceFromConfig resolves runtime credentials from environment variables
// named in cfg and wires read-only HTTP clients and the GitHub GitOps client.
func NewServiceFromConfig(cfg Config, cluster ClusterStatusProvider, httpClient *http.Client) (*Service, error) {
	norm := cfg.Normalized()
	if norm.Token == "" && norm.TokenEnv != "" {
		norm.Token = strings.TrimSpace(os.Getenv(norm.TokenEnv))
	}
	if norm.GitHubAppPrivateKey == "" && norm.GitHubAppPrivateKeyEnv != "" {
		norm.GitHubAppPrivateKey = strings.TrimSpace(os.Getenv(norm.GitHubAppPrivateKeyEnv))
	}
	if norm.ClusterStatusToken == "" && norm.ClusterStatusTokenEnv != "" {
		norm.ClusterStatusToken = strings.TrimSpace(os.Getenv(norm.ClusterStatusTokenEnv))
	}

	svc := &Service{
		Config:  norm,
		Cluster: cluster,
		Now:     time.Now,
	}

	if norm.RepoURL != "" {
		ghClient, err := NewGitHubGitOpsClient(norm, httpClient)
		if err != nil {
			return nil, err
		}
		svc.GitOps = ghClient
	}
	if svc.Cluster == nil && norm.ClusterStatusURL != "" {
		svc.Cluster = &HTTPClusterStatusClient{
			EndpointURL: norm.ClusterStatusURL,
			BearerToken: norm.ClusterStatusToken,
			HTTPClient:  httpClient,
		}
	}
	if norm.AlertmanagerURL != "" {
		svc.Alerts = &AlertmanagerClient{
			BaseURL:    norm.AlertmanagerURL,
			HTTPClient: httpClient,
		}
	}
	if norm.K3sReleaseURL != "" {
		svc.Releases = &K3sReleaseClient{
			FeedURL:        norm.K3sReleaseURL,
			ReleaseBaseURL: norm.K3sReleaseBaseURL,
			HTTPClient:     httpClient,
		}
	}
	return svc, nil
}

func (s *Service) currentTime() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) configPath() string {
	if s != nil && s.GitOps != nil {
		if p := strings.TrimSpace(s.GitOps.RepoMeta().ConfigPath); p != "" {
			return p
		}
	}
	if s != nil {
		if p := strings.TrimSpace(s.Config.Normalized().ConfigPath); p != "" {
			return p
		}
	}
	return DefaultConfigPath
}

// GetSettings reads the current cluster.auto_maintenance settings from GitOps
// (falling back to defaults when the section is not yet present in cluster.yml)
// alongside canonical defaults, schema metadata, and any open maintenance PR.
func (s *Service) GetSettings(ctx context.Context) (SettingsResponse, error) {
	defaults := DefaultSettings()
	cfgPath := s.configPath()
	resp := SettingsResponse{
		Settings: defaults,
		Defaults: defaults,
		Schema:   Schema(cfgPath),
		Source: SettingsSourceInfo{
			FilePath: cfgPath,
		},
	}

	if s == nil || s.GitOps == nil {
		return resp, nil
	}

	meta := s.GitOps.RepoMeta()
	resp.Source.RepoURL = meta.RepoURL
	resp.Source.BaseBranch = meta.BaseBranch
	resp.Source.FilePath = meta.ConfigPath

	file, err := s.GitOps.ReadConfig(ctx)
	if err != nil {
		return SettingsResponse{}, err
	}
	parsed, err := ParseClusterConfigYAML(file.Content)
	if err != nil {
		return SettingsResponse{}, err
	}
	resp.Settings = parsed.Settings
	resp.Source.Configured = parsed.HasAutoMaintenance
	resp.Source.FileSHA = file.SHA
	resp.Source.ConfiguredK3sVersion = parsed.K3sVersion

	if pr, prErr := s.GitOps.LookupOpenPR(ctx); prErr == nil && pr != nil {
		resp.Source.OpenPR = pr
	}
	return resp, nil
}

// GetStatus gathers live read-only cluster status, active safety gate alerts,
// K3s version comparisons, and next maintenance windows.
func (s *Service) GetStatus(ctx context.Context) (StatusSnapshot, error) {
	now := s.currentTime()
	var (
		wg            sync.WaitGroup
		settings      = DefaultSettings()
		configuredK3s = ""
		gitopsSource  = SourceUnconfigured
		clusterSnap   *ClusterSnapshot
		clusterSource = SourceUnconfigured
		alerts        []ActiveAlert
		alertSource   = SourceUnconfigured
	)

	if s != nil && s.GitOps != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			file, err := s.GitOps.ReadConfig(ctx)
			if err != nil {
				gitopsSource = SourceUnavailable
				return
			}
			parsed, pErr := ParseClusterConfigYAML(file.Content)
			if pErr != nil {
				gitopsSource = SourceUnavailable
				return
			}
			settings = parsed.Settings
			configuredK3s = parsed.K3sVersion
			gitopsSource = SourceOK
		}()
	}

	if s != nil && s.Cluster != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap, err := s.Cluster.CollectClusterStatus(ctx)
			if err != nil {
				clusterSource = SourceUnavailable
				return
			}
			clusterSnap = &snap
			clusterSource = SourceOK
		}()
	}

	if s != nil && s.Alerts != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			list, err := s.Alerts.ListActiveAlerts(ctx)
			if err != nil {
				alertSource = SourceUnavailable
				return
			}
			alerts = list
			alertSource = SourceOK
		}()
	}
	wg.Wait()

	// Determine current baseline K3s version for patch vs minor release lookup.
	baselineVersion := configuredK3s
	if clusterSnap != nil {
		for _, n := range clusterSnap.Nodes {
			v := strings.TrimSpace(n.K3sVersion)
			if v == "" {
				continue
			}
			if baselineVersion == "" || CompareK3sVersions(v, baselineVersion) < 0 {
				baselineVersion = v
			}
		}
	}

	var (
		releaseInfo   *K3sReleaseInfo
		releaseSource = SourceUnconfigured
	)
	if s != nil && s.Releases != nil {
		info, err := s.Releases.LatestRelease(ctx, baselineVersion, settings.K3sUpgrade.Channel)
		if err != nil {
			releaseSource = SourceUnavailable
		} else {
			releaseInfo = &info
			releaseSource = SourceOK
		}
	}

	return EvaluateStatus(
		now,
		settings,
		configuredK3s,
		clusterSnap,
		clusterSource,
		alerts,
		alertSource,
		releaseInfo,
		releaseSource,
		gitopsSource,
	), nil
}

// UpdateSettings validates settings deterministically, renders a minimal
// GitOps patch against data/configs/cluster.yml, and either returns a structured
// dry-run preview or opens/updates a GitOps pull request.
func (s *Service) UpdateSettings(ctx context.Context, actor string, req UpdateSettingsRequest, dryRun bool) (UpdateSettingsResponse, error) {
	normalized, err := NormalizeAndValidate(req.Settings)
	if err != nil {
		return UpdateSettingsResponse{}, err
	}
	if s == nil || s.GitOps == nil {
		return UpdateSettingsResponse{}, ErrGitOpsNotConfigured
	}

	meta := s.GitOps.RepoMeta()
	if pat, denied := agentharness.MatchDeniedPath(meta.ConfigPath, nil); denied {
		return UpdateSettingsResponse{}, fmt.Errorf("config path %q matches denied pattern %q", meta.ConfigPath, pat)
	}

	file, err := s.GitOps.ReadConfig(ctx)
	if err != nil {
		return UpdateSettingsResponse{}, err
	}
	updatedYAML, changed, err := PatchClusterConfigYAML(file.Content, normalized)
	if err != nil {
		return UpdateSettingsResponse{}, err
	}

	diff := UnifiedDiff(meta.ConfigPath, string(file.Content), string(updatedYAML))
	if leak, found := agentharness.ScanPatchForSecrets(diff); found {
		return UpdateSettingsResponse{}, fmt.Errorf("generated patch rejected: matched secret pattern %q", leak)
	}

	resp := UpdateSettingsResponse{
		DryRun:     dryRun,
		Changed:    changed,
		FilePath:   meta.ConfigPath,
		BaseBranch: meta.BaseBranch,
		Branch:     meta.Branch,
		Settings:   normalized,
		Diff:       diff,
	}

	if !changed {
		resp.Summary = fmt.Sprintf("No changes to cluster.auto_maintenance in %s", meta.ConfigPath)
		return resp, nil
	}

	resp.Summary = fmt.Sprintf("Update cluster.auto_maintenance in %s", meta.ConfigPath)
	if dryRun {
		return resp, nil
	}

	commitMsg := strings.TrimSpace(req.CommitMessage)
	if commitMsg == "" {
		commitMsg = "chore(maintenance): update cluster.auto_maintenance settings"
	} else if len(commitMsg) > 240 {
		commitMsg = commitMsg[:240]
	}

	prTitle := "chore(maintenance): update cluster auto-maintenance settings"
	prBody := renderMaintenancePRBody(actor, meta.ConfigPath, normalized, diff)

	pr, err := s.GitOps.ApplyConfigPR(ctx, ApplyPRRequest{
		FilePath:      meta.ConfigPath,
		BaseBranch:    meta.BaseBranch,
		Branch:        meta.Branch,
		BaseFileSHA:   file.SHA,
		UpdatedYAML:   updatedYAML,
		UnifiedDiff:   diff,
		CommitMessage: commitMsg,
		PRTitle:       prTitle,
		PRBody:        prBody,
		Draft:         meta.Draft,
	})
	if err != nil {
		return UpdateSettingsResponse{}, err
	}
	resp.PR = &pr
	return resp, nil
}

func renderMaintenancePRBody(actor, filePath string, s Settings, diff string) string {
	who := strings.TrimSpace(actor)
	if who == "" {
		who = "authenticated operator"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "Updates `cluster.auto_maintenance` in `%s` (requested by `%s`).\n\n", filePath, who)

	fmt.Fprintf(&b, "### OS & CVE Auto-Updates\n")
	fmt.Fprintf(&b, "- Unattended upgrades enabled: `%t`\n", s.OSUpdates.UnattendedUpgradesEnabled)
	fmt.Fprintf(&b, "- Auto-reboot enabled: `%t`\n", s.OSUpdates.AutoRebootEnabled)
	fmt.Fprintf(&b, "- Reboot days: `%s`\n", strings.Join(s.OSUpdates.RebootDays, ", "))
	fmt.Fprintf(&b, "- Reboot window: `%s` – `%s` (`%s`)\n", s.OSUpdates.StartTime, s.OSUpdates.EndTime, s.OSUpdates.TimeZone)
	fmt.Fprintf(&b, "- Lock release delay: `%s`\n\n", s.OSUpdates.LockReleaseDelay)

	fmt.Fprintf(&b, "### K3s Cluster Auto-Upgrade\n")
	fmt.Fprintf(&b, "- Enabled: `%t`\n", s.K3sUpgrade.Enabled)
	fmt.Fprintf(&b, "- Channel: `%s`\n", s.K3sUpgrade.Channel)
	fmt.Fprintf(&b, "- Schedule: `%s` `%s` (`%s`)\n", s.K3sUpgrade.Day, s.K3sUpgrade.Window, s.OSUpdates.TimeZone)
	fmt.Fprintf(&b, "- Concurrency: `%d`\n", s.K3sUpgrade.Concurrency)
	fmt.Fprintf(&b, "- Approval mode: `%s`\n\n", s.K3sUpgrade.ApprovalMode)

	fmt.Fprintf(&b, "### Safety Gates\n")
	fmt.Fprintf(&b, "- Require Vault unsealed: `%t`\n", s.SafetyGates.RequireVaultUnsealed)
	fmt.Fprintf(&b, "- Require Longhorn ready: `%t`\n", s.SafetyGates.RequireLonghornReady)
	fmt.Fprintf(&b, "- Require CNPG healthy: `%t`\n", s.SafetyGates.RequireCNPGHealthy)
	fmt.Fprintf(&b, "- Require nodes ready: `%t`\n", s.SafetyGates.RequireNodesReady)
	fmt.Fprintf(&b, "- Abort on critical alerts: `%t`\n", s.SafetyGates.AbortOnCriticalAlerts)

	if strings.TrimSpace(diff) != "" {
		truncated := diff
		if len(truncated) > 12000 {
			truncated = truncated[:12000] + "\n... (diff truncated)"
		}
		fmt.Fprintf(&b, "\n### Diff Preview\n\n```diff\n%s```\n", truncated)
	}
	return b.String()
}
