package agentharness

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// GitHubAppTokenProvider mints and caches short-lived GitHub App installation
// access tokens using standard-library RS256 JWT signing (zero external deps).
type GitHubAppTokenProvider struct {
	appID          string
	installationID string
	privateKey     *rsa.PrivateKey
	apiBaseURL     string
	httpClient     *http.Client

	mu          sync.Mutex
	cachedToken string
	expiresAt   time.Time
}

// NewGitHubAppTokenProvider builds a GitHubAppTokenProvider from an App ID,
// installation ID, and PEM-encoded RSA private key (PKCS#1 or PKCS#8).
func NewGitHubAppTokenProvider(appID, installationID, pemKey, apiBaseURL string, httpClient *http.Client) (*GitHubAppTokenProvider, error) {
	appID = strings.TrimSpace(appID)
	installationID = strings.TrimSpace(installationID)
	pemKey = strings.TrimSpace(pemKey)
	if appID == "" || installationID == "" || pemKey == "" {
		return nil, errors.New("github app id, installation id, and private key are required")
	}
	key, err := parseRSAPrivateKeyPEM(pemKey)
	if err != nil {
		return nil, err
	}
	apiBase := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	return &GitHubAppTokenProvider{
		appID:          appID,
		installationID: installationID,
		privateKey:     key,
		apiBaseURL:     apiBase,
		httpClient:     httpClient,
	}, nil
}

// Token returns a valid installation access token, minting a new one if none is
// cached or the cached token expires within 2 minutes.
func (p *GitHubAppTokenProvider) Token(ctx context.Context) (string, error) {
	if p == nil {
		return "", errors.New("github app token provider is nil")
	}
	p.mu.Lock()
	if p.cachedToken != "" && time.Until(p.expiresAt) > 2*time.Minute {
		tok := p.cachedToken
		p.mu.Unlock()
		return tok, nil
	}
	p.mu.Unlock()

	jwtToken, err := p.mintJWT(time.Now().UTC())
	if err != nil {
		return "", fmt.Errorf("mint github app JWT: %w", err)
	}
	endpoint := fmt.Sprintf("%s/app/installations/%s/access_tokens", p.apiBaseURL, url.PathEscape(p.installationID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(`{}`)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kubebee-sre")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("request github app installation token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("github app token endpoint returned %d", resp.StatusCode)
	}
	var payload struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("decode github app token response: %w", err)
	}
	tok := strings.TrimSpace(payload.Token)
	if tok == "" {
		return "", errors.New("github app token response contained empty token")
	}
	exp := payload.ExpiresAt
	if exp.IsZero() {
		exp = time.Now().UTC().Add(50 * time.Minute)
	}

	p.mu.Lock()
	p.cachedToken = tok
	p.expiresAt = exp
	p.mu.Unlock()
	return tok, nil
}

func (p *GitHubAppTokenProvider) mintJWT(now time.Time) (string, error) {
	headerBytes, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	})
	claimsBytes, _ := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": p.appID,
	})
	encHeader := base64.RawURLEncoding.EncodeToString(headerBytes)
	encClaims := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := encHeader + "." + encClaims

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func parseRSAPrivateKeyPEM(raw string) (*rsa.PrivateKey, error) {
	normalized := strings.ReplaceAll(strings.TrimSpace(raw), `\n`, "\n")
	block, _ := pem.Decode([]byte(normalized))
	if block == nil {
		return nil, errors.New("invalid PEM block for github app private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse github app RSA private key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github app private key must be RSA")
	}
	return rsaKey, nil
}

// CloseGitHubPullRequest optionally posts an explanatory comment on a PR and
// transitions the pull request to closed state (used when an underlying SRE
// issue resolves before the PR is merged).
func CloseGitHubPullRequest(ctx context.Context, client *http.Client, apiBaseURL, repoURL, token string, prNumber int, comment string) error {
	if prNumber <= 0 {
		return errors.New("valid pull request number is required")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("gitops token is required to close pull request")
	}
	parsedRepo, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || parsedRepo.Host == "" {
		return fmt.Errorf("invalid repo URL %q", repoURL)
	}
	owner, repo, err := parseOwnerRepo(parsedRepo.Path)
	if err != nil {
		return err
	}
	apiBase := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if apiBase == "" {
		if derived := deriveGitOpsAPIBase(parsedRepo); derived != nil {
			apiBase = strings.TrimRight(derived.String(), "/")
		}
	}
	if apiBase == "" {
		return errors.New("unable to derive gitops API base URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}

	if msg := strings.TrimSpace(comment); msg != "" {
		commentURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", apiBase, owner, repo, prNumber)
		bodyBytes, _ := json.Marshal(map[string]string{"body": msg})
		cReq, err := http.NewRequestWithContext(ctx, http.MethodPost, commentURL, bytes.NewReader(bodyBytes))
		if err == nil {
			cReq.Header.Set("Authorization", "Bearer "+token)
			cReq.Header.Set("Accept", "application/vnd.github+json")
			cReq.Header.Set("Content-Type", "application/json")
			cReq.Header.Set("User-Agent", "kubebee-sre")
			if cResp, cErr := client.Do(cReq); cErr == nil && cResp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(cResp.Body, 16*1024))
				_ = cResp.Body.Close()
			}
		}
	}

	patchURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", apiBase, owner, repo, prNumber)
	patchBytes, _ := json.Marshal(map[string]string{"state": "closed"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, bytes.NewReader(patchBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kubebee-sre")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("close pull request #%d: %w", prNumber, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("close pull request #%d failed with HTTP %d", prNumber, resp.StatusCode)
	}
	return nil
}

// LookupGitHubBranchPR checks GitHub for an existing open or closed-without-merge
// pull request matching either the exact deterministic head branch or an open PR
// sharing the same controller/category branchStem.
func LookupGitHubBranchPR(ctx context.Context, client *http.Client, apiBaseURL, repoURL, token, branch, branchStem string) (*PRLookupResult, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return &PRLookupResult{}, nil
	}
	parsedRepo, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || parsedRepo.Host == "" {
		return nil, fmt.Errorf("invalid repo URL %q", repoURL)
	}
	owner, repo, err := parseOwnerRepo(parsedRepo.Path)
	if err != nil {
		return nil, err
	}
	apiBase := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if apiBase == "" {
		if derived := deriveGitOpsAPIBase(parsedRepo); derived != nil {
			apiBase = strings.TrimRight(derived.String(), "/")
		}
	}
	if apiBase == "" {
		return nil, errors.New("unable to derive gitops API base URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	type ghPR struct {
		Number   int        `json:"number"`
		State    string     `json:"state"`
		HTMLURL  string     `json:"html_url"`
		Draft    bool       `json:"draft"`
		MergedAt *time.Time `json:"merged_at"`
		Head     struct {
			Ref string `json:"ref"`
		} `json:"head"`
	}
	fetch := func(endpoint string) ([]ghPR, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "kubebee-sre")
		resp, doErr := client.Do(req)
		if doErr != nil {
			return nil, doErr
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return nil, fmt.Errorf("github pulls lookup HTTP %d", resp.StatusCode)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		var prs []ghPR
		if decErr := json.Unmarshal(raw, &prs); decErr != nil {
			return nil, decErr
		}
		return prs, nil
	}

	// 1. Exact deterministic branch match (both open and closed-without-merge).
	if b := strings.TrimSpace(branch); b != "" {
		exactURL := fmt.Sprintf("%s/repos/%s/%s/pulls?state=all&head=%s&per_page=10",
			apiBase, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(owner+":"+b))
		prs, fetchErr := fetch(exactURL)
		if fetchErr != nil {
			return nil, fetchErr
		}
		var closedUnmerged *ghPR
		for i := range prs {
			pr := &prs[i]
			if strings.EqualFold(pr.State, "open") {
				return &PRLookupResult{
					Found:    true,
					State:    "open",
					PRURL:    pr.HTMLURL,
					PRNumber: pr.Number,
					Branch:   pr.Head.Ref,
					Draft:    pr.Draft,
				}, nil
			}
			if strings.EqualFold(pr.State, "closed") && pr.MergedAt == nil && closedUnmerged == nil {
				closedUnmerged = pr
			}
		}
		if closedUnmerged != nil {
			return &PRLookupResult{
				Found:    true,
				State:    "closed",
				Merged:   false,
				PRURL:    closedUnmerged.HTMLURL,
				PRNumber: closedUnmerged.Number,
				Branch:   closedUnmerged.Head.Ref,
				Draft:    closedUnmerged.Draft,
			}, nil
		}
	}

	// 2. Fallback: match any currently open PR sharing the same controller+category stem
	// (prevents duplicate PRs alongside legacy pod-hash branch names).
	if stem := strings.TrimSpace(branchStem); stem != "" {
		openURL := fmt.Sprintf("%s/repos/%s/%s/pulls?state=open&per_page=100",
			apiBase, url.PathEscape(owner), url.PathEscape(repo))
		prs, fetchErr := fetch(openURL)
		if fetchErr != nil {
			return nil, fetchErr
		}
		for i := range prs {
			pr := &prs[i]
			if strings.HasPrefix(pr.Head.Ref, stem) {
				return &PRLookupResult{
					Found:    true,
					State:    "open",
					PRURL:    pr.HTMLURL,
					PRNumber: pr.Number,
					Branch:   pr.Head.Ref,
					Draft:    pr.Draft,
				}, nil
			}
		}
	}

	return &PRLookupResult{}, nil
}
