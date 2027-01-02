package maintenance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/kubebee-com/sre/pkg/agentharness"
	"github.com/kubebee-com/sre/pkg/identity"
)

const maintenanceBranchSuffix = "auto-maintenance-settings"

// Config holds centralized typed configuration for the Auto-Maintenance backend.
// Secrets are never serialized in JSON/YAML; deployment config supplies env var
// names (TokenEnv / GitHubAppPrivateKeyEnv) resolved at runtime.
type Config struct {
	RepoURL                 string `json:"repo_url,omitempty"`
	APIBaseURL              string `json:"api_base_url,omitempty"`
	BaseBranch              string `json:"base_branch,omitempty"`
	BranchPrefix            string `json:"branch_prefix,omitempty"`
	ConfigPath              string `json:"config_path,omitempty"`
	TokenEnv                string `json:"token_env,omitempty"`
	GitHubAppID             string `json:"github_app_id,omitempty"`
	GitHubAppInstallationID string `json:"github_app_installation_id,omitempty"`
	GitHubAppPrivateKeyEnv  string `json:"github_app_private_key_env,omitempty"`
	PRDraft                 bool   `json:"pr_draft,omitempty"`
	AlertmanagerURL         string `json:"alertmanager_url,omitempty"`
	K3sReleaseURL           string `json:"k3s_release_url,omitempty"`
	K3sReleaseBaseURL       string `json:"k3s_release_base_url,omitempty"`
	ClusterStatusURL        string `json:"cluster_status_url,omitempty"`
	ClusterStatusTokenEnv   string `json:"cluster_status_token_env,omitempty"`
	KuredNamespace          string `json:"kured_namespace,omitempty"`
	KuredDaemonSet          string `json:"kured_daemonset,omitempty"`
	VaultNamespace          string `json:"vault_namespace,omitempty"`
	LonghornNamespace       string `json:"longhorn_namespace,omitempty"`

	// Runtime-only secret values, never serialized.
	Token               string `json:"-" yaml:"-"`
	GitHubAppPrivateKey string `json:"-" yaml:"-"`
	ClusterStatusToken  string `json:"-" yaml:"-"`
}

// Normalized returns a copy of Config populated with safe defaults.
func (c Config) Normalized() Config {
	out := c
	out.RepoURL = strings.TrimSpace(out.RepoURL)
	out.APIBaseURL = strings.TrimRight(strings.TrimSpace(out.APIBaseURL), "/")
	out.BaseBranch = strings.TrimSpace(out.BaseBranch)
	if out.BaseBranch == "" {
		out.BaseBranch = DefaultBaseBranch
	}
	out.BranchPrefix = strings.TrimSpace(out.BranchPrefix)
	if out.BranchPrefix == "" {
		out.BranchPrefix = DefaultBranchPrefix
	}
	if !strings.HasSuffix(out.BranchPrefix, "/") {
		out.BranchPrefix += "/"
	}
	out.ConfigPath = cleanRepoPath(out.ConfigPath)
	if out.ConfigPath == "" {
		out.ConfigPath = DefaultConfigPath
	}
	out.AlertmanagerURL = strings.TrimRight(strings.TrimSpace(out.AlertmanagerURL), "/")
	out.K3sReleaseURL = strings.TrimSpace(out.K3sReleaseURL)
	out.K3sReleaseBaseURL = strings.TrimRight(strings.TrimSpace(out.K3sReleaseBaseURL), "/")
	out.ClusterStatusURL = strings.TrimSpace(out.ClusterStatusURL)
	return out
}

// Validate checks Config strictly for safe URLs, env var IDs, and allowed config paths.
func (c Config) Validate() error {
	rawPath := strings.TrimSpace(c.ConfigPath)
	if rawPath != "" {
		if strings.HasPrefix(rawPath, "/") || strings.Contains(rawPath, "\\") || hasPathTraversalSegment(rawPath) {
			return errors.New("invalid maintenance config_path")
		}
	}
	norm := c.Normalized()
	if norm.RepoURL != "" {
		if err := validateEndpointURL(norm.RepoURL, true); err != nil {
			return fmt.Errorf("invalid maintenance repo_url: %w", err)
		}
		if _, _, err := parseRepoOwnerAndName(norm.RepoURL); err != nil {
			return fmt.Errorf("invalid maintenance repo_url: %w", err)
		}
	}
	if norm.APIBaseURL != "" {
		if err := validateEndpointURL(norm.APIBaseURL, true); err != nil {
			return fmt.Errorf("invalid maintenance api_base_url: %w", err)
		}
	}
	if norm.K3sReleaseURL != "" {
		if err := validateEndpointURL(norm.K3sReleaseURL, true); err != nil {
			return fmt.Errorf("invalid maintenance k3s_release_url: %w", err)
		}
	}
	if norm.K3sReleaseBaseURL != "" {
		if err := validateEndpointURL(norm.K3sReleaseBaseURL, true); err != nil {
			return fmt.Errorf("invalid maintenance k3s_release_base_url: %w", err)
		}
	}
	if norm.AlertmanagerURL != "" {
		if err := validateEndpointURL(norm.AlertmanagerURL, false); err != nil {
			return fmt.Errorf("invalid maintenance alertmanager_url: %w", err)
		}
	}
	if norm.ClusterStatusURL != "" {
		if err := validateEndpointURL(norm.ClusterStatusURL, false); err != nil {
			return fmt.Errorf("invalid maintenance cluster_status_url: %w", err)
		}
	}
	if strings.Contains(norm.ConfigPath, "..") || strings.HasPrefix(norm.ConfigPath, "/") {
		return errors.New("invalid maintenance config_path")
	}
	if pat, denied := agentharness.MatchDeniedPath(norm.ConfigPath, nil); denied {
		return fmt.Errorf("maintenance config_path %q matches denied pattern %q", norm.ConfigPath, pat)
	}
	for _, pair := range [][2]string{
		{"token_env", norm.TokenEnv},
		{"github_app_private_key_env", norm.GitHubAppPrivateKeyEnv},
		{"cluster_status_token_env", norm.ClusterStatusTokenEnv},
	} {
		if pair[1] != "" && !identity.ValidID(pair[1]) {
			return fmt.Errorf("invalid maintenance %s identifier", pair[0])
		}
	}
	if strings.ContainsAny(norm.BaseBranch, " \t\r\n") || strings.ContainsAny(norm.BranchPrefix, " \t\r\n") {
		return errors.New("invalid maintenance git branch configuration")
	}
	branch := norm.DeterministicBranch()
	if branch == "" || branch == norm.BaseBranch || branch == "main" || branch == "master" {
		return errors.New("maintenance PR branch must differ from base branch")
	}
	return nil
}

// DeterministicBranch returns the dedicated GitOps PR branch name for settings updates.
func (c Config) DeterministicBranch() string {
	norm := c.Normalized()
	return norm.BranchPrefix + maintenanceBranchSuffix
}

func validateEndpointURL(raw string, requireHTTPS bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("must be a clean URL without credentials or fragments")
	}
	if requireHTTPS && u.Scheme != "https" {
		return errors.New("HTTPS scheme required")
	}
	if !requireHTTPS && u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("HTTP or HTTPS scheme required")
	}
	return nil
}

func cleanRepoPath(raw string) string {
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")), "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func hasPathTraversalSegment(raw string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// RepoFile represents a file read from the GitOps repository.
type RepoFile struct {
	Path    string
	Branch  string
	SHA     string
	Content []byte
}

// PullRequestInfo describes an opened or updated GitOps pull request.
type PullRequestInfo struct {
	Number     int    `json:"number"`
	URL        string `json:"url"`
	Branch     string `json:"branch"`
	BaseBranch string `json:"base_branch"`
	State      string `json:"state"`
	Draft      bool   `json:"draft"`
	Updated    bool   `json:"updated"`
	CommitSHA  string `json:"commit_sha,omitempty"`
}

// ApplyPRRequest encapsulates a validated GitOps settings change ready to commit & open/update a PR.
type ApplyPRRequest struct {
	FilePath      string
	BaseBranch    string
	Branch        string
	BaseFileSHA   string
	UpdatedYAML   []byte
	UnifiedDiff   string
	CommitMessage string
	PRTitle       string
	PRBody        string
	Draft         bool
}

// GitOpsClient reads and submits pull requests against the GitOps repository.
type GitOpsClient interface {
	RepoMeta() GitOpsRepoMeta
	ReadConfig(ctx context.Context) (RepoFile, error)
	LookupOpenPR(ctx context.Context) (*PullRequestInfo, error)
	ApplyConfigPR(ctx context.Context, req ApplyPRRequest) (PullRequestInfo, error)
}

// GitOpsRepoMeta exposes non-secret repository coordinates for API responses.
type GitOpsRepoMeta struct {
	RepoURL    string
	BaseBranch string
	Branch     string
	ConfigPath string
	Draft      bool
}

// GitHubGitOpsClient implements GitOpsClient against GitHub REST API v3 using
// either a GitHub App installation token provider or a static Bearer token.
type GitHubGitOpsClient struct {
	owner         string
	repo          string
	repoURL       string
	apiBaseURL    string
	baseBranch    string
	branch        string
	configPath    string
	draft         bool
	staticToken   string
	tokenProvider *agentharness.GitHubAppTokenProvider
	httpClient    *http.Client
}

// NewGitHubGitOpsClient builds a GitHubGitOpsClient from typed maintenance Config.
func NewGitHubGitOpsClient(cfg Config, httpClient *http.Client) (*GitHubGitOpsClient, error) {
	if rawPath := strings.TrimSpace(cfg.ConfigPath); rawPath != "" {
		if strings.HasPrefix(rawPath, "/") || strings.Contains(rawPath, "\\") || hasPathTraversalSegment(rawPath) {
			return nil, errors.New("invalid maintenance config_path")
		}
	}
	norm := cfg.Normalized()
	if norm.RepoURL == "" {
		return nil, ErrGitOpsNotConfigured
	}
	owner, repo, err := parseRepoOwnerAndName(norm.RepoURL)
	if err != nil {
		return nil, err
	}
	if pat, denied := agentharness.MatchDeniedPath(norm.ConfigPath, nil); denied {
		return nil, fmt.Errorf("config path %q matches denied pattern %q", norm.ConfigPath, pat)
	}
	apiBase := norm.APIBaseURL
	if apiBase == "" {
		apiBase, err = deriveAPIBaseFromRepoURL(norm.RepoURL)
		if err != nil {
			return nil, err
		}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}

	var tokenProvider *agentharness.GitHubAppTokenProvider
	if strings.TrimSpace(norm.GitHubAppID) != "" &&
		strings.TrimSpace(norm.GitHubAppInstallationID) != "" &&
		strings.TrimSpace(norm.GitHubAppPrivateKey) != "" {
		tp, err := agentharness.NewGitHubAppTokenProvider(
			norm.GitHubAppID,
			norm.GitHubAppInstallationID,
			norm.GitHubAppPrivateKey,
			apiBase,
			httpClient,
		)
		if err != nil {
			return nil, err
		}
		tokenProvider = tp
	}
	staticToken := strings.TrimSpace(norm.Token)
	if tokenProvider == nil && staticToken == "" {
		return nil, errors.New("gitops credentials required (github app or bearer token)")
	}

	return &GitHubGitOpsClient{
		owner:         owner,
		repo:          repo,
		repoURL:       norm.RepoURL,
		apiBaseURL:    strings.TrimRight(apiBase, "/"),
		baseBranch:    norm.BaseBranch,
		branch:        norm.DeterministicBranch(),
		configPath:    norm.ConfigPath,
		draft:         norm.PRDraft,
		staticToken:   staticToken,
		tokenProvider: tokenProvider,
		httpClient:    httpClient,
	}, nil
}

func (c *GitHubGitOpsClient) RepoMeta() GitOpsRepoMeta {
	return GitOpsRepoMeta{
		RepoURL:    c.repoURL,
		BaseBranch: c.baseBranch,
		Branch:     c.branch,
		ConfigPath: c.configPath,
		Draft:      c.draft,
	}
}

func (c *GitHubGitOpsClient) authToken(ctx context.Context) (string, error) {
	if c.tokenProvider != nil {
		return c.tokenProvider.Token(ctx)
	}
	if c.staticToken == "" {
		return "", errors.New("gitops bearer token is empty")
	}
	return c.staticToken, nil
}

func (c *GitHubGitOpsClient) ReadConfig(ctx context.Context) (RepoFile, error) {
	return c.readFileAtRef(ctx, c.configPath, c.baseBranch)
}

func (c *GitHubGitOpsClient) readFileAtRef(ctx context.Context, filePath, ref string) (RepoFile, error) {
	token, err := c.authToken(ctx)
	if err != nil {
		return RepoFile{}, err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		c.apiBaseURL,
		url.PathEscape(c.owner),
		url.PathEscape(c.repo),
		escapeRepoFilePath(filePath),
		url.QueryEscape(ref),
	)
	body, status, err := c.doJSON(ctx, http.MethodGet, endpoint, token, nil)
	if err != nil {
		return RepoFile{}, err
	}
	if status == http.StatusNotFound {
		return RepoFile{}, fmt.Errorf("file %s not found on branch %s: %w", filePath, ref, ErrUnavailable)
	}
	if status < 200 || status >= 300 {
		return RepoFile{}, fmt.Errorf("github contents read HTTP %d: %w", status, ErrUnavailable)
	}
	var payload struct {
		SHA      string `json:"sha"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return RepoFile{}, fmt.Errorf("decode github file contents: %w", err)
	}
	if payload.Encoding != "" && !strings.EqualFold(payload.Encoding, "base64") {
		return RepoFile{}, fmt.Errorf("unsupported github content encoding %q", payload.Encoding)
	}
	cleaned := strings.ReplaceAll(strings.ReplaceAll(payload.Content, "\n", ""), "\r", "")
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return RepoFile{}, fmt.Errorf("decode base64 file content: %w", err)
	}
	return RepoFile{
		Path:    filePath,
		Branch:  ref,
		SHA:     payload.SHA,
		Content: decoded,
	}, nil
}

func (c *GitHubGitOpsClient) LookupOpenPR(ctx context.Context) (*PullRequestInfo, error) {
	token, err := c.authToken(ctx)
	if err != nil {
		return nil, err
	}
	res, err := agentharness.LookupGitHubBranchPR(ctx, c.httpClient, c.apiBaseURL, c.repoURL, token, c.branch, "")
	if err != nil {
		return nil, err
	}
	if res == nil || !res.Found || !strings.EqualFold(res.State, "open") {
		return nil, nil
	}
	return &PullRequestInfo{
		Number:     res.PRNumber,
		URL:        res.PRURL,
		Branch:     res.Branch,
		BaseBranch: c.baseBranch,
		State:      "open",
		Draft:      res.Draft,
	}, nil
}

func (c *GitHubGitOpsClient) ApplyConfigPR(ctx context.Context, req ApplyPRRequest) (PullRequestInfo, error) {
	if pat, denied := agentharness.MatchDeniedPath(req.FilePath, nil); denied {
		return PullRequestInfo{}, fmt.Errorf("refusing to modify denied path %q (%s)", req.FilePath, pat)
	}
	if leak, found := agentharness.ScanPatchForSecrets(req.UnifiedDiff); found {
		return PullRequestInfo{}, fmt.Errorf("refusing to commit patch containing secret pattern %q", leak)
	}
	if req.Branch == "" || req.Branch == req.BaseBranch || req.Branch == "main" || req.Branch == "master" {
		return PullRequestInfo{}, errors.New("refusing to push maintenance settings directly to base branch")
	}

	token, err := c.authToken(ctx)
	if err != nil {
		return PullRequestInfo{}, err
	}

	existingPR, err := c.LookupOpenPR(ctx)
	if err != nil {
		return PullRequestInfo{}, err
	}

	branchExisted, err := c.ensureBranch(ctx, token, req.BaseBranch, req.Branch, existingPR == nil)
	if err != nil {
		return PullRequestInfo{}, err
	}

	// If an open PR branch already existed, read the branch's current file SHA so
	// the commit updates cleanly without spurious 409s against the branch tip.
	fileSHA := req.BaseFileSHA
	if branchExisted && existingPR != nil {
		branchFile, rErr := c.readFileAtRef(ctx, req.FilePath, req.Branch)
		if rErr != nil {
			return PullRequestInfo{}, fmt.Errorf("read current file SHA on open PR branch %s: %w", req.Branch, rErr)
		}
		if branchFile.SHA != "" {
			fileSHA = branchFile.SHA
		}
	}

	commitSHA, err := c.commitFile(ctx, token, req.FilePath, req.Branch, fileSHA, req.CommitMessage, req.UpdatedYAML)
	if err != nil {
		return PullRequestInfo{}, err
	}

	if existingPR != nil && existingPR.Number > 0 {
		if err := c.updatePullRequest(ctx, token, existingPR.Number, req.PRTitle, req.PRBody); err != nil {
			return PullRequestInfo{}, err
		}
		existingPR.Updated = true
		existingPR.CommitSHA = commitSHA
		return *existingPR, nil
	}

	pr, err := c.createPullRequest(ctx, token, req.PRTitle, req.PRBody, req.Branch, req.BaseBranch, req.Draft)
	if err != nil {
		return PullRequestInfo{}, err
	}
	pr.CommitSHA = commitSHA
	return pr, nil
}

func (c *GitHubGitOpsClient) ensureBranch(ctx context.Context, token, baseBranch, branch string, resetIfStale bool) (bool, error) {
	// Check if feature branch already exists.
	branchRefURL := fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s",
		c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo), escapeRepoFilePath(branch))
	_, status, err := c.doJSON(ctx, http.MethodGet, branchRefURL, token, nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusOK {
		if !resetIfStale {
			return true, nil
		}
		// No open PR exists for this branch (e.g. previous PR was merged or closed
		// without deleting the branch); reset it cleanly to current baseBranch HEAD.
		baseSHA, err := c.resolveBranchHeadSHA(ctx, token, baseBranch)
		if err != nil {
			return false, err
		}
		updateRefURL := fmt.Sprintf("%s/repos/%s/%s/git/refs/heads/%s",
			c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo), escapeRepoFilePath(branch))
		_, patchStatus, err := c.doJSON(ctx, http.MethodPatch, updateRefURL, token, map[string]any{
			"sha":   baseSHA,
			"force": true,
		})
		if err != nil {
			return false, err
		}
		if patchStatus < 200 || patchStatus >= 300 {
			return false, fmt.Errorf("reset stale branch %s HTTP %d: %w", branch, patchStatus, ErrUnavailable)
		}
		return false, nil
	}
	if status != http.StatusNotFound {
		return false, fmt.Errorf("check branch %s HTTP %d: %w", branch, status, ErrUnavailable)
	}

	baseSHA, err := c.resolveBranchHeadSHA(ctx, token, baseBranch)
	if err != nil {
		return false, err
	}

	createRefURL := fmt.Sprintf("%s/repos/%s/%s/git/refs",
		c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo))
	_, createStatus, err := c.doJSON(ctx, http.MethodPost, createRefURL, token, map[string]string{
		"ref": "refs/heads/" + branch,
		"sha": baseSHA,
	})
	if err != nil {
		return false, err
	}
	if createStatus == http.StatusUnprocessableEntity {
		// Race: branch was just created concurrently.
		return true, nil
	}
	if createStatus < 200 || createStatus >= 300 {
		return false, fmt.Errorf("create branch %s HTTP %d: %w", branch, createStatus, ErrUnavailable)
	}
	return false, nil
}

func (c *GitHubGitOpsClient) resolveBranchHeadSHA(ctx context.Context, token, branch string) (string, error) {
	baseRefURL := fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s",
		c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo), escapeRepoFilePath(branch))
	baseBody, baseStatus, err := c.doJSON(ctx, http.MethodGet, baseRefURL, token, nil)
	if err != nil {
		return "", err
	}
	if baseStatus != http.StatusOK {
		return "", fmt.Errorf("resolve base branch %s HTTP %d: %w", branch, baseStatus, ErrUnavailable)
	}
	var refPayload struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := json.Unmarshal(baseBody, &refPayload); err != nil || strings.TrimSpace(refPayload.Object.SHA) == "" {
		return "", fmt.Errorf("invalid base branch ref payload for %s", branch)
	}
	return strings.TrimSpace(refPayload.Object.SHA), nil
}

func (c *GitHubGitOpsClient) commitFile(ctx context.Context, token, filePath, branch, sha, message string, content []byte) (string, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo), escapeRepoFilePath(filePath))
	payload := map[string]string{
		"message": message,
		"content": base64.StdEncoding.EncodeToString(content),
		"branch":  branch,
	}
	if strings.TrimSpace(sha) != "" {
		payload["sha"] = strings.TrimSpace(sha)
	}
	respBody, status, err := c.doJSON(ctx, http.MethodPut, endpoint, token, payload)
	if err != nil {
		return "", err
	}
	if status == http.StatusConflict {
		return "", ErrConflict
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("commit %s HTTP %d: %w", filePath, status, ErrUnavailable)
	}
	var res struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	_ = json.Unmarshal(respBody, &res)
	return res.Commit.SHA, nil
}

func (c *GitHubGitOpsClient) createPullRequest(ctx context.Context, token, title, body, head, base string, draft bool) (PullRequestInfo, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls",
		c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo))
	respBody, status, err := c.doJSON(ctx, http.MethodPost, endpoint, token, map[string]any{
		"title": title,
		"body":  body,
		"head":  head,
		"base":  base,
		"draft": draft,
	})
	if err != nil {
		return PullRequestInfo{}, err
	}
	if status == http.StatusConflict || status == http.StatusUnprocessableEntity {
		return PullRequestInfo{}, ErrConflict
	}
	if status < 200 || status >= 300 {
		return PullRequestInfo{}, fmt.Errorf("create pull request HTTP %d: %w", status, ErrUnavailable)
	}
	var pr struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
		Draft   bool   `json:"draft"`
	}
	if err := json.Unmarshal(respBody, &pr); err != nil {
		return PullRequestInfo{}, fmt.Errorf("decode pull request response: %w", err)
	}
	return PullRequestInfo{
		Number:     pr.Number,
		URL:        pr.HTMLURL,
		Branch:     head,
		BaseBranch: base,
		State:      pr.State,
		Draft:      pr.Draft,
		Updated:    false,
	}, nil
}

func (c *GitHubGitOpsClient) updatePullRequest(ctx context.Context, token string, number int, title, body string) error {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d",
		c.apiBaseURL, url.PathEscape(c.owner), url.PathEscape(c.repo), number)
	_, status, err := c.doJSON(ctx, http.MethodPatch, endpoint, token, map[string]string{
		"title": title,
		"body":  body,
	})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("update pull request #%d HTTP %d: %w", number, status, ErrUnavailable)
	}
	return nil
}

func (c *GitHubGitOpsClient) doJSON(ctx context.Context, method, endpoint, token string, reqBody any) ([]byte, int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "kubebee-sre")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("github request %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return rawResp, resp.StatusCode, nil
}

func parseRepoOwnerAndName(repoURL string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || u.Host == "" {
		return "", "", fmt.Errorf("invalid repository URL %q", repoURL)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("repository URL %q must include owner/repo", repoURL)
	}
	owner := strings.TrimSpace(parts[0])
	repo := strings.TrimSuffix(strings.TrimSpace(parts[1]), ".git")
	if owner == "" || repo == "" {
		return "", "", fmt.Errorf("repository URL %q must include non-empty owner/repo", repoURL)
	}
	return owner, repo, nil
}

func deriveAPIBaseFromRepoURL(repoURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid repository URL %q", repoURL)
	}
	host := strings.ToLower(u.Hostname())
	if host == "github.com" || host == "www.github.com" {
		return "https://api.github.com", nil
	}
	return fmt.Sprintf("%s://%s/api/v3", u.Scheme, u.Host), nil
}

func escapeRepoFilePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
