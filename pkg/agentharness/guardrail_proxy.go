package agentharness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubebee-com/sre/pkg/sanitizer"
)

const (
	defaultProxySAProjectedDir = "/var/run/secrets/sre-proxy"
	defaultKubeSAFallbackDir   = "/var/run/secrets/kubernetes.io/serviceaccount"
	maxProxyBodyBytes          = 8 << 20 // 8 MiB
)

// GuardrailProxyConfig configures the in-pod (or sidecar) security guardrail
// proxy that mediates all Kubernetes API, LLM API, GitOps, and HTTP egress
// requests for an untrusted AI sandbox container.
type GuardrailProxyConfig struct {
	Phase                  Phase
	ProxyToken             string `json:"-" yaml:"-"`
	KubeBindAddr           string
	LLMBindAddr            string
	GitOpsBindAddr         string
	EgressBindAddr         string
	KubeAPIServerURL       string
	KubeTokenFile          string
	KubeCAFile             string
	KubeInsecureSkipTLS    bool
	OpenAIEndpoint         string
	OpenAIAPIKey           string `json:"-" yaml:"-"`
	GitOpsRepoURL          string
	GitOpsBaseBranch       string
	GitOpsBranchPrefix     string
	GitOpsROToken          string `json:"-" yaml:"-"`
	GitOpsToken            string `json:"-" yaml:"-"`
	GitOpsAPIBaseURL       string // optional override (e.g. GitHub Enterprise / test server)
	UpstreamEgressProxyURL string
	AllowedEgressHosts     []string
	AllowedNamespaces      []string
	SecretValues           []string `json:"-" yaml:"-"`
	LookupIPAddr           func(ctx context.Context, host string) ([]net.IPAddr, error)
}

func (c GuardrailProxyConfig) normalized() GuardrailProxyConfig {
	out := c
	if out.Phase == "" {
		out.Phase = PhasePlan
	}
	if strings.TrimSpace(out.KubeBindAddr) == "" {
		out.KubeBindAddr = fmt.Sprintf("127.0.0.1:%d", GuardrailKubePort)
	}
	if strings.TrimSpace(out.LLMBindAddr) == "" {
		out.LLMBindAddr = fmt.Sprintf("127.0.0.1:%d", GuardrailLLMPort)
	}
	if strings.TrimSpace(out.GitOpsBindAddr) == "" {
		out.GitOpsBindAddr = fmt.Sprintf("127.0.0.1:%d", GuardrailGitOpsPort)
	}
	if strings.TrimSpace(out.EgressBindAddr) == "" {
		out.EgressBindAddr = fmt.Sprintf("127.0.0.1:%d", GuardrailEgressProxyPort)
	}
	if strings.TrimSpace(out.KubeAPIServerURL) == "" {
		host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
		port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
		if host != "" {
			if port == "" {
				port = "443"
			}
			out.KubeAPIServerURL = "https://" + net.JoinHostPort(host, port)
		} else {
			out.KubeAPIServerURL = "https://kubernetes.default.svc"
		}
	}
	if strings.TrimSpace(out.KubeTokenFile) == "" {
		projected := defaultProxySAProjectedDir + "/token"
		if _, err := os.Stat(projected); err == nil {
			out.KubeTokenFile = projected
		} else {
			out.KubeTokenFile = defaultKubeSAFallbackDir + "/token"
		}
	}
	if strings.TrimSpace(out.KubeCAFile) == "" {
		projected := defaultProxySAProjectedDir + "/ca.crt"
		if _, err := os.Stat(projected); err == nil {
			out.KubeCAFile = projected
		} else {
			out.KubeCAFile = defaultKubeSAFallbackDir + "/ca.crt"
		}
	}
	if strings.TrimSpace(out.GitOpsBaseBranch) == "" {
		out.GitOpsBaseBranch = DefaultGitOpsBaseBranch
	}
	if strings.TrimSpace(out.GitOpsBranchPrefix) == "" {
		out.GitOpsBranchPrefix = DefaultGitOpsBranchPrefix
	}
	if out.LookupIPAddr == nil {
		out.LookupIPAddr = net.DefaultResolver.LookupIPAddr
	}
	return out
}

// GuardrailProxy runs 4 focused local listeners (Kube API, LLM API, GitOps, and
// forward HTTP/CONNECT egress) enforcing Phase 1 RO vs Phase 2 bounded writes,
// Secret denial, IMDS denial, and credential isolation.
type GuardrailProxy struct {
	cfg               GuardrailProxyConfig
	redactor          *sanitizer.Redactor
	kubeURL           *url.URL
	kubeClient        *http.Client
	llmURL            *url.URL
	gitopsURL         *url.URL
	gitopsAPIURL      *url.URL
	upstreamProxy     *url.URL
	allowedHosts      map[string]struct{}
	trustedInfraHosts map[string]struct{}
	allowedNS         map[string]struct{}
	publicClient      *http.Client
	infraClient       *http.Client
}

// NewGuardrailProxy builds a GuardrailProxy from cfg.
func NewGuardrailProxy(cfg GuardrailProxyConfig) (*GuardrailProxy, error) {
	norm := cfg.normalized()
	secrets := append([]string(nil), norm.SecretValues...)
	for _, s := range []string{norm.OpenAIAPIKey, norm.GitOpsToken, norm.ProxyToken} {
		if strings.TrimSpace(s) != "" {
			secrets = append(secrets, s)
		}
	}
	redactor := sanitizer.RedactorForSecrets(secrets...)

	kubeURL, err := url.Parse(strings.TrimSpace(norm.KubeAPIServerURL))
	if err != nil || kubeURL.Host == "" {
		return nil, fmt.Errorf("invalid kube-apiserver URL %q", norm.KubeAPIServerURL)
	}
	kubeClient, err := buildKubeProxyClient(norm)
	if err != nil {
		return nil, err
	}

	p := &GuardrailProxy{
		cfg:               norm,
		redactor:          redactor,
		kubeURL:           kubeURL,
		kubeClient:        kubeClient,
		allowedHosts:      make(map[string]struct{}),
		trustedInfraHosts: make(map[string]struct{}),
		allowedNS:         make(map[string]struct{}),
	}

	if ep := strings.TrimSpace(norm.OpenAIEndpoint); ep != "" {
		parsed, err := url.Parse(ep)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("invalid OpenAI endpoint %q", ep)
		}
		p.llmURL = parsed
		h := strings.ToLower(parsed.Hostname())
		p.allowedHosts[h] = struct{}{}
		p.trustedInfraHosts[h] = struct{}{}
	}
	if repo := strings.TrimSpace(norm.GitOpsRepoURL); repo != "" {
		parsed, err := url.Parse(repo)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("invalid GitOps repo URL %q", repo)
		}
		p.gitopsURL = parsed
		host := strings.ToLower(parsed.Hostname())
		p.allowedHosts[host] = struct{}{}
		p.trustedInfraHosts[host] = struct{}{}
		if host == "github.com" {
			p.allowedHosts["api.github.com"] = struct{}{}
			p.trustedInfraHosts["api.github.com"] = struct{}{}
		}
	}
	if apiBase := strings.TrimSpace(norm.GitOpsAPIBaseURL); apiBase != "" {
		parsed, err := url.Parse(apiBase)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("invalid GitOps API base URL %q", apiBase)
		}
		p.gitopsAPIURL = parsed
		h := strings.ToLower(parsed.Hostname())
		p.allowedHosts[h] = struct{}{}
		p.trustedInfraHosts[h] = struct{}{}
	} else if p.gitopsURL != nil {
		p.gitopsAPIURL = deriveGitOpsAPIBase(p.gitopsURL)
		if p.gitopsAPIURL != nil {
			h := strings.ToLower(p.gitopsAPIURL.Hostname())
			p.allowedHosts[h] = struct{}{}
			p.trustedInfraHosts[h] = struct{}{}
		}
	}
	if up := strings.TrimSpace(norm.UpstreamEgressProxyURL); up != "" {
		parsed, err := url.Parse(up)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("invalid upstream egress proxy URL %q", up)
		}
		p.upstreamProxy = parsed
	}
	for _, h := range norm.AllowedEgressHosts {
		trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if trimmed != "" {
			if parsed, err := url.Parse("https://" + trimmed); err == nil && parsed.Hostname() != "" {
				trimmed = strings.ToLower(parsed.Hostname())
			}
			if !isIMDSHostOrIP(trimmed) {
				p.allowedHosts[trimmed] = struct{}{}
			}
		}
	}
	for _, ns := range norm.AllowedNamespaces {
		if trimmed := strings.TrimSpace(ns); trimmed != "" {
			p.allowedNS[trimmed] = struct{}{}
		}
	}

	p.publicClient = p.buildHTTPClient(false)
	p.infraClient = p.buildHTTPClient(true)
	return p, nil
}

func buildKubeProxyClient(cfg GuardrailProxyConfig) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.KubeInsecureSkipTLS, //nolint:gosec // explicit test/config option only
	}
	if caFile := strings.TrimSpace(cfg.KubeCAFile); caFile != "" {
		if caBytes, err := os.ReadFile(caFile); err == nil && len(caBytes) > 0 {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caBytes) {
				tlsCfg.RootCAs = pool
			}
		}
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.TLSClientConfig = tlsCfg
	return &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func (p *GuardrailProxy) buildHTTPClient(allowTrustedInfraPrivate bool) *http.Client {
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	if p.upstreamProxy != nil {
		tr.Proxy = http.ProxyURL(p.upstreamProxy)
	} else {
		tr.Proxy = nil
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.guardedDialContextWithPolicy(ctx, network, address, allowTrustedInfraPrivate)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Start runs all 4 guardrail listeners until ctx is cancelled.
func (p *GuardrailProxy) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	kubeTLSConfig, err := generateLoopbackTLSConfig()
	if err != nil {
		return fmt.Errorf("generate guardrail kube loopback TLS cert: %w", err)
	}
	type listenerSpec struct {
		name    string
		addr    string
		handler http.Handler
		tlsCfg  *tls.Config
	}
	specs := []listenerSpec{
		{name: "kube", addr: p.cfg.KubeBindAddr, handler: p.KubeHandler(), tlsCfg: kubeTLSConfig},
		{name: "llm", addr: p.cfg.LLMBindAddr, handler: p.LLMHandler()},
		{name: "gitops", addr: p.cfg.GitOpsBindAddr, handler: p.GitOpsHandler()},
		{name: "egress", addr: p.cfg.EgressBindAddr, handler: p.EgressHandler()},
	}
	servers := make([]*http.Server, 0, len(specs))
	errCh := make(chan error, len(specs))
	var wg sync.WaitGroup

	for _, spec := range specs {
		ln, err := net.Listen("tcp", spec.addr)
		if err != nil {
			for _, srv := range servers {
				_ = srv.Close()
			}
			return fmt.Errorf("listen guardrail %s proxy on %s: %w", spec.name, spec.addr, err)
		}
		serveLn := ln
		if spec.tlsCfg != nil {
			// Multiplex TLS (client-go/kubectl/helm/flux over https://127.0.0.1)
			// and plain HTTP (loopback healthchecks and non-TLS test callers).
			serveLn = newPeekTLSListener(ln, spec.tlsCfg)
		}
		srv := &http.Server{
			Handler:           spec.handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)
		wg.Add(1)
		go func(name string, s *http.Server, l net.Listener) {
			defer wg.Done()
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("guardrail %s proxy: %w", name, err)
			}
		}(spec.name, srv, serveLn)
	}
	log.Printf("guardrail-proxy listening phase=%s kube=%s llm=%s gitops=%s egress=%s",
		p.cfg.Phase, p.cfg.KubeBindAddr, p.cfg.LLMBindAddr, p.cfg.GitOpsBindAddr, p.cfg.EgressBindAddr)

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	wg.Wait()
	return runErr
}

// KubeHandler returns the HTTP handler for the guarded Kubernetes API proxy.
func (p *GuardrailProxy) KubeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		if !p.authorizeLoopbackRequest(r) {
			writeProxyError(w, http.StatusUnauthorized, "unauthorized guardrail proxy caller")
			return
		}
		if isUpgradeRequest(r) {
			writeProxyError(w, http.StatusForbidden, "interactive stream upgrades (exec/attach/portforward) are forbidden")
			return
		}
		allowed, reason := ValidateKubeRequest(p.cfg.Phase, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, p.allowedNS)
		if !allowed {
			writeProxyError(w, http.StatusForbidden, reason)
			return
		}

		target := *p.kubeURL
		proxy := &httputil.ReverseProxy{
			Transport: p.kubeClient.Transport,
			Director: func(req *http.Request) {
				req.URL.Scheme = target.Scheme
				req.URL.Host = target.Host
				req.Host = target.Host
				req.URL.Path = singleJoiningSlash(target.Path, r.URL.Path)
				req.URL.RawPath = ""
				req.URL.RawQuery = r.URL.RawQuery
				req.Header.Del("Authorization")
				if tok := p.readKubeToken(); tok != "" {
					req.Header.Set("Authorization", "Bearer "+tok)
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				return p.sanitizeHTTPResponse(resp)
			},
			ErrorHandler: p.proxyErrorHandler("kube"),
		}
		proxy.ServeHTTP(w, r)
	})
}

// LLMHandler forwards LLM requests strictly to the configured OpenAIEndpoint,
// injecting the real OPENAI_API_KEY so the untrusted agent never reads it.
func (p *GuardrailProxy) LLMHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		if !p.authorizeLoopbackRequest(r) {
			writeProxyError(w, http.StatusUnauthorized, "unauthorized LLM proxy caller")
			return
		}
		if p.llmURL == nil {
			writeProxyError(w, http.StatusServiceUnavailable, "LLM upstream endpoint is not configured")
			return
		}
		target := *p.llmURL
		proxy := &httputil.ReverseProxy{
			Transport: p.infraClient.Transport,
			Director: func(req *http.Request) {
				req.URL.Scheme = target.Scheme
				req.URL.Host = target.Host
				req.Host = target.Host
				basePath := strings.TrimRight(target.Path, "/")
				reqPath := r.URL.Path
				if basePath != "" && !strings.HasPrefix(reqPath, basePath) {
					req.URL.Path = basePath + singleJoiningSlash("", reqPath)
				} else {
					req.URL.Path = reqPath
				}
				req.URL.RawPath = ""
				req.URL.RawQuery = r.URL.RawQuery
				req.Header.Del("Authorization")
				req.Header.Del("X-Api-Key")
				req.Header.Del("X-SRE-Proxy-Token")
				if key := strings.TrimSpace(p.cfg.OpenAIAPIKey); key != "" {
					req.Header.Set("Authorization", "Bearer "+key)
				}
			},
			ErrorHandler: p.proxyErrorHandler("llm"),
		}
		proxy.ServeHTTP(w, r)
	})
}

// GitOpsHandler mediates read-only git clone/fetch in Phase 1 and branch-scoped
// git push + PR creation in Phase 2 without exposing GITOPS_TOKEN to the agent.
func (p *GuardrailProxy) GitOpsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		if r.URL.Path == "/gitops/pr" {
			p.handleGitOpsPR(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/git/") && r.URL.Path != "/git" {
			writeProxyError(w, http.StatusNotFound, "unknown gitops proxy path")
			return
		}
		if p.gitopsURL == nil {
			writeProxyError(w, http.StatusServiceUnavailable, "GitOps repository URL is not configured")
			return
		}
		if !p.authorizeGitOpsRequest(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="kubebee-gitops"`)
			writeProxyError(w, http.StatusUnauthorized, "unauthorized GitOps proxy caller")
			return
		}

		isReceivePack := strings.Contains(r.URL.Path, "git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack"
		if isReceivePack {
			if p.cfg.Phase != PhaseApply {
				writeProxyError(w, http.StatusForbidden, "GitOps pushes are forbidden in Phase 1 read-only mode")
				return
			}
			if r.Method == http.MethodPost {
				bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxProxyBodyBytes+1))
				if err != nil {
					writeProxyError(w, http.StatusBadRequest, "failed to read git push payload")
					return
				}
				if len(bodyBytes) > maxProxyBodyBytes {
					writeProxyError(w, http.StatusRequestEntityTooLarge, "git push payload exceeds guardrail limit")
					return
				}
				if ok, reason := validateGitReceivePackRefs(bodyBytes, p.cfg.GitOpsBaseBranch, p.cfg.GitOpsBranchPrefix); !ok {
					writeProxyError(w, http.StatusForbidden, reason)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				r.ContentLength = int64(len(bodyBytes))
			}
		}

		target := *p.gitopsURL
		repoBasePath := strings.TrimRight(target.Path, "/")
		relPath := strings.TrimPrefix(r.URL.Path, "/git")
		if relPath == "" {
			relPath = "/"
		}
		if repoBasePath != "" && !strings.HasPrefix(relPath, repoBasePath) {
			relPath = repoBasePath + relPath
		}

		proxy := &httputil.ReverseProxy{
			Transport: p.infraClient.Transport,
			Director: func(req *http.Request) {
				req.URL.Scheme = target.Scheme
				req.URL.Host = target.Host
				req.Host = target.Host
				req.URL.Path = relPath
				req.URL.RawPath = ""
				req.URL.RawQuery = r.URL.RawQuery
				req.Header.Del("Authorization")
				if p.cfg.Phase == PhaseApply && strings.TrimSpace(p.cfg.GitOpsToken) != "" {
					req.SetBasicAuth("x-access-token", strings.TrimSpace(p.cfg.GitOpsToken))
				} else if roTok := strings.TrimSpace(p.cfg.GitOpsROToken); roTok != "" && !isReceivePack {
					req.SetBasicAuth("x-access-token", roTok)
				}
			},
			ErrorHandler: p.proxyErrorHandler("gitops"),
		}
		proxy.ServeHTTP(w, r)
	})
}

func (p *GuardrailProxy) handleGitOpsPR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeProxyError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !p.authorizeLoopbackRequest(r) {
		writeProxyError(w, http.StatusUnauthorized, "unauthorized GitOps PR caller")
		return
	}
	if p.cfg.Phase != PhaseApply {
		writeProxyError(w, http.StatusForbidden, "GitOps PR creation is forbidden in Phase 1 read-only mode")
		return
	}
	if p.gitopsURL == nil || p.gitopsAPIURL == nil {
		writeProxyError(w, http.StatusServiceUnavailable, "GitOps repository is not configured")
		return
	}
	token := strings.TrimSpace(p.cfg.GitOpsToken)
	if token == "" {
		writeProxyError(w, http.StatusServiceUnavailable, "GitOps PR token is not mounted")
		return
	}

	var req struct {
		Title string `json:"title"`
		Body  string `json:"body"`
		Head  string `json:"head"`
		Base  string `json:"base"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeProxyError(w, http.StatusBadRequest, "invalid PR request JSON")
		return
	}
	req.Head = strings.TrimSpace(req.Head)
	req.Base = strings.TrimSpace(req.Base)
	if req.Base == "" {
		req.Base = p.cfg.GitOpsBaseBranch
	}
	req.Title = strings.TrimSpace(p.redactor.SanitizeText(req.Title))
	req.Body = p.redactor.SanitizeText(req.Body)
	if req.Head == "" || !strings.HasPrefix(req.Head, p.cfg.GitOpsBranchPrefix) {
		writeProxyError(w, http.StatusForbidden, fmt.Sprintf("PR head branch must start with %q", p.cfg.GitOpsBranchPrefix))
		return
	}
	if req.Head == req.Base || isProtectedBranch(req.Head) {
		writeProxyError(w, http.StatusForbidden, "refusing PR from protected branch")
		return
	}
	if req.Title == "" {
		writeProxyError(w, http.StatusBadRequest, "PR title is required")
		return
	}

	owner, repo, err := parseOwnerRepo(p.gitopsURL.Path)
	if err != nil {
		writeProxyError(w, http.StatusBadRequest, err.Error())
		return
	}
	apiEndpoint := strings.TrimRight(p.gitopsAPIURL.String(), "/") + fmt.Sprintf("/repos/%s/%s/pulls", owner, repo)
	payload, _ := json.Marshal(map[string]string{
		"title": req.Title,
		"body":  req.Body,
		"head":  req.Head,
		"base":  req.Base,
	})
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, apiEndpoint, bytes.NewReader(payload))
	if err != nil {
		writeProxyError(w, http.StatusInternalServerError, "failed to build PR request")
		return
	}
	upReq.Header.Set("Authorization", "Bearer "+token)
	upReq.Header.Set("Accept", "application/vnd.github+json")
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("User-Agent", "kubebee-sre-guardrail-proxy")

	resp, err := p.infraClient.Do(upReq)
	if err != nil {
		writeProxyError(w, http.StatusBadGateway, p.redactor.SanitizeText(err.Error()))
		return
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeProxyError(w, http.StatusBadGateway, fmt.Sprintf("GitOps provider rejected PR (%d): %s", resp.StatusCode, p.redactor.SanitizeText(string(rawResp))))
		return
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
		URL     string `json:"url"`
		Number  int    `json:"number"`
	}
	_ = json.Unmarshal(rawResp, &pr)
	prURL := pr.HTMLURL
	if prURL == "" {
		prURL = pr.URL
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pr_url":    p.redactor.SanitizeURL(prURL),
		"pr_number": pr.Number,
		"head":      req.Head,
		"base":      req.Base,
	})
}

// EgressHandler enforces outbound HTTP/HTTPS CONNECT allowlisting while
// blocking IMDS, RFC1918 LANs, CGNAT, loopback, and DNS rebinding.
func (p *GuardrailProxy) EgressHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			p.handleConnectTunnel(w, r)
			return
		}
		if !r.URL.IsAbs() {
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "ok\n")
				return
			}
			writeProxyError(w, http.StatusBadRequest, "absolute URL required for HTTP egress proxy")
			return
		}
		if r.URL.User != nil {
			writeProxyError(w, http.StatusForbidden, "embedded URL credentials are forbidden")
			return
		}
		scheme := strings.ToLower(r.URL.Scheme)
		if scheme != "https" && scheme != "http" {
			writeProxyError(w, http.StatusForbidden, "unsupported proxy URI scheme")
			return
		}
		port := r.URL.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		if ok, reason := p.validateEgressHostPort(r.Context(), r.URL.Hostname(), port); !ok {
			writeProxyError(w, http.StatusForbidden, reason)
			return
		}

		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		outReq.Header.Del("Proxy-Authorization")
		outReq.Header.Del("Proxy-Connection")
		resp, err := p.publicClient.Do(outReq)
		if err != nil {
			writeProxyError(w, http.StatusBadGateway, p.redactor.SanitizeText(err.Error()))
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, maxProxyBodyBytes))
	})
}

func (p *GuardrailProxy) handleConnectTunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(r.Host))
	if err != nil || host == "" || port == "" {
		writeProxyError(w, http.StatusBadRequest, "invalid CONNECT authority")
		return
	}
	if ok, reason := p.validateEgressHostPort(r.Context(), host, port); !ok {
		writeProxyError(w, http.StatusForbidden, reason)
		return
	}

	targetConn, err := p.guardedDialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		safeErr := p.redactor.SanitizeText(err.Error())
		log.Printf("guardrail-proxy egress CONNECT error port=%s: %s", port, safeErr)
		writeProxyError(w, http.StatusBadGateway, safeErr)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = targetConn.Close()
		writeProxyError(w, http.StatusInternalServerError, "HTTP hijacking unavailable")
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = targetConn.Close()
		return
	}
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = clientConn.Close()
			_ = targetConn.Close()
		})
	}
	go func() {
		_, _ = io.Copy(targetConn, clientConn)
		closeBoth()
	}()
	go func() {
		_, _ = io.Copy(clientConn, targetConn)
		closeBoth()
	}()
}

// ValidateKubeRequest enforces strict Kubernetes API access controls:
//   - Secrets, ServiceAccount tokens, pods/exec, pods/attach, pods/portforward,
//     and proxy subresources are ALWAYS blocked (Phase 1 and Phase 2).
//   - Phase 1 ("plan") allows ONLY read-only GET/HEAD/OPTIONS.
//   - Phase 2 ("apply") allows bounded operational mutations, blocking RBAC,
//     CRDs, webhooks, force deletes, and protected namespace writes.
func ValidateKubeRequest(phase Phase, method, rawPath, rawQuery string, allowedNamespaces map[string]struct{}) (bool, string) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if upperMethod == "" {
		return false, "HTTP method is required"
	}
	if strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e") || strings.Contains(strings.ToLower(rawPath), "%2f") {
		return false, "path traversal in Kubernetes API path is forbidden"
	}
	cleaned := path.Clean("/" + strings.TrimSpace(rawPath))
	queryValues, _ := url.ParseQuery(rawQuery)

	if upperMethod == http.MethodDelete {
		if gp := strings.TrimSpace(queryValues.Get("gracePeriodSeconds")); gp == "0" {
			return false, "force deletion (gracePeriodSeconds=0) is forbidden"
		}
	}

	isReadOnly := upperMethod == http.MethodGet || upperMethod == http.MethodHead || upperMethod == http.MethodOptions
	if phase == PhasePlan && !isReadOnly {
		return false, fmt.Sprintf("Kubernetes %s mutations are forbidden in Phase 1 read-only mode", upperMethod)
	}
	switch upperMethod {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false, fmt.Sprintf("HTTP method %q is forbidden", upperMethod)
	}

	group, ns, resource, subresource, isDiscovery := parseKubeAPIPath(cleaned)
	if isDiscovery {
		if !isReadOnly {
			return false, "mutations on API discovery paths are forbidden"
		}
		return true, ""
	}
	if resource == "" {
		return false, "unrecognized Kubernetes API path is blocked fail-closed"
	}

	resLower := strings.ToLower(resource)
	subLower := strings.ToLower(subresource)
	groupLower := strings.ToLower(group)

	// Unconditionally deny Secrets, token endpoints, and exec/attach/portforward/proxy pivots in BOTH phases.
	if resLower == "secrets" || resLower == "tokenreviews" || resLower == "certificatesigningrequests" || resLower == "selfsubjectaccessreviews" {
		if !(isReadOnly && resLower == "selfsubjectaccessreviews") {
			return false, fmt.Sprintf("Kubernetes resource %q is strictly blocked by guardrail proxy", resource)
		}
	}
	switch subLower {
	case "exec", "attach", "portforward", "proxy", "token", "ephemeralcontainers", "eviction":
		return false, fmt.Sprintf("Kubernetes subresource %q is strictly blocked by guardrail proxy", subresource)
	}

	if isReadOnly {
		return true, ""
	}

	// Phase 2 bounded write policy.
	switch groupLower {
	case "rbac.authorization.k8s.io", "authorization.k8s.io", "authentication.k8s.io",
		"admissionregistration.k8s.io", "apiextensions.k8s.io", "certificates.k8s.io":
		return false, fmt.Sprintf("mutations on sensitive API group %q are forbidden", group)
	}

	nsLower := strings.ToLower(strings.TrimSpace(ns))
	isFluxPatch := strings.HasSuffix(groupLower, ".toolkit.fluxcd.io") && upperMethod == http.MethodPatch
	if isProtectedSandboxNamespace(nsLower) && !isFluxPatch {
		if _, explicitlyAllowed := allowedNamespaces[nsLower]; !explicitlyAllowed {
			return false, fmt.Sprintf("mutations inside protected namespace %q are forbidden", ns)
		}
	}

	switch {
	case groupLower == "" && resLower == "pods" && upperMethod == http.MethodDelete:
		return true, ""
	case groupLower == "" && resLower == "nodes" && (upperMethod == http.MethodPatch || upperMethod == http.MethodPut):
		return true, ""
	case groupLower == "apps" && (resLower == "deployments" || resLower == "statefulsets" || resLower == "daemonsets" || resLower == "replicasets") &&
		(upperMethod == http.MethodPatch || upperMethod == http.MethodPut):
		return true, ""
	case groupLower == "batch" && (resLower == "jobs" || resLower == "cronjobs") &&
		(upperMethod == http.MethodDelete || upperMethod == http.MethodPatch):
		return true, ""
	case (groupLower == "networking.k8s.io" || groupLower == "discovery.k8s.io") &&
		(resLower == "ingresses" || resLower == "endpointslices") && upperMethod == http.MethodPatch:
		return true, ""
	case isFluxPatch && (resLower == "helmreleases" || resLower == "kustomizations" || resLower == "gitrepositories"):
		return true, ""
	default:
		return false, fmt.Sprintf("Kubernetes %s on %s (%s) is not in the Phase 2 remediation allowlist", upperMethod, resource, group)
	}
}

func parseKubeAPIPath(cleaned string) (group, namespace, resource, subresource string, isDiscovery bool) {
	trimmed := strings.Trim(cleaned, "/")
	if trimmed == "" {
		return "", "", "", "", true
	}
	parts := strings.Split(trimmed, "/")
	switch parts[0] {
	case "version", "healthz", "readyz", "livez", "openapi":
		return "", "", "", "", true
	case "api":
		if len(parts) <= 2 {
			return "", "", "", "", true
		}
		rest := parts[2:]
		if len(rest) > 0 && rest[0] == "watch" {
			rest = rest[1:]
		}
		return parseResourceSegments("", rest)
	case "apis":
		if len(parts) <= 3 {
			return "", "", "", "", true
		}
		group = parts[1]
		rest := parts[3:]
		if len(rest) > 0 && rest[0] == "watch" {
			rest = rest[1:]
		}
		return parseResourceSegments(group, rest)
	default:
		return "", "", "", "", false
	}
}

func parseResourceSegments(group string, rest []string) (string, string, string, string, bool) {
	if len(rest) == 0 {
		return group, "", "", "", true
	}
	if rest[0] == "namespaces" && len(rest) >= 3 {
		ns := rest[1]
		res := rest[2]
		sub := ""
		if len(rest) >= 5 {
			sub = rest[4]
		}
		return group, ns, res, sub, false
	}
	res := rest[0]
	sub := ""
	if len(rest) >= 3 {
		sub = rest[2]
	}
	return group, "", res, sub, false
}

func isProtectedSandboxNamespace(ns string) bool {
	switch ns {
	case "kube-system", "kube-public", "kube-node-lease", "sre", "flux-system":
		return true
	default:
		return false
	}
}

func (p *GuardrailProxy) validateEgressHostPort(ctx context.Context, rawHost, rawPort string) (bool, string) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
	if host == "" {
		return false, "egress target host is required"
	}
	portNum, err := strconv.Atoi(strings.TrimSpace(rawPort))
	if err != nil || portNum <= 0 || portNum > 65535 {
		return false, "invalid egress port"
	}
	if isIMDSHostOrIP(host) {
		return false, "cloud metadata / IMDS egress is strictly blocked"
	}
	if _, allowed := p.allowedHosts[host]; !allowed {
		return false, fmt.Sprintf("egress host %q is not on the sandbox allowlist", host)
	}
	if portNum != 443 && portNum != 80 && portNum != 8080 && portNum != 8443 {
		return false, fmt.Sprintf("egress port %d is not permitted", portNum)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !p.isAllowedDialIP(host, ip, false) {
			return false, fmt.Sprintf("egress IP %s is blocked by LAN/IMDS policy", ip)
		}
		return true, ""
	}
	ips, err := p.cfg.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return false, fmt.Sprintf("DNS resolution failed for %q", host)
	}
	for _, candidate := range ips {
		if !p.isAllowedDialIP(host, candidate.IP, false) {
			return false, fmt.Sprintf("DNS resolution for %q returned blocked internal/IMDS IP %s", host, candidate.IP)
		}
	}
	return true, ""
}

func (p *GuardrailProxy) guardedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return p.guardedDialContextWithPolicy(ctx, network, address, false)
}

func (p *GuardrailProxy) guardedDialContextWithPolicy(ctx context.Context, network, address string, allowTrustedInfraPrivate bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address")
	}
	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if isIMDSHostOrIP(cleanHost) {
		return nil, fmt.Errorf("blocked IMDS dial %q", cleanHost)
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		if !p.isAllowedDialIP(cleanHost, ip, allowTrustedInfraPrivate) {
			return nil, fmt.Errorf("blocked internal/IMDS IP %s", ip)
		}
		return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	ips, err := p.cfg.LookupIPAddr(ctx, cleanHost)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("DNS resolution failed for %q", cleanHost)
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	for _, candidate := range ips {
		if !p.isAllowedDialIP(cleanHost, candidate.IP, allowTrustedInfraPrivate) {
			return nil, fmt.Errorf("blocked internal/IMDS IP %s for %q", candidate.IP, cleanHost)
		}
	}
	var lastErr error
	for _, candidate := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("dial failed")
	}
	return nil, lastErr
}

func (p *GuardrailProxy) isAllowedDialIP(host string, ip net.IP, allowTrustedInfraPrivate bool) bool {
	if ip == nil {
		return false
	}
	if isIMDSIP(ip) {
		return false
	}
	// Allow configured upstream proxy (non-IMDS/non-link-local).
	if p.upstreamProxy != nil && strings.EqualFold(host, p.upstreamProxy.Hostname()) {
		return !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified()
	}
	if _, allowed := p.allowedHosts[host]; allowed && isLoopbackAllowedForTest(host) {
		return true
	}
	if allowTrustedInfraPrivate {
		if _, trusted := p.trustedInfraHosts[host]; trusted && isClusterServiceOrPodIP(ip) {
			return true
		}
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsUnspecified() && !ip.IsMulticast() && !isCGNATIP(ip) && !isULAIP(ip)
}

// isClusterServiceOrPodIP allows split-horizon cluster service/ingress IPs
// (10.0.0.0/8, 172.16.0.0/12) strictly for operator-configured LLM/GitOps
// hosts while keeping 192.168.0.0/16 LAN, CGNAT, loopback, and IMDS blocked.
func isClusterServiceOrPodIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4[0] == 10 {
		return true
	}
	return ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31
}

func isLoopbackAllowedForTest(host string) bool {
	return host == "127.0.0.1" || host == "localhost"
}

func isIMDSHostOrIP(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch h {
	case "169.254.169.254", "metadata.google.internal", "metadata.goog", "metadata", "100.100.100.200", "fd00:ec2::254", "fd00:c1::a9fe:a9fe":
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return isIMDSIP(ip)
	}
	return false
}

func isIMDSIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 169.254.0.0/16 (link-local + AWS/GCP/Azure IMDS) and 100.100.100.200 (Alibaba)
		return (ip4[0] == 169 && ip4[1] == 254) || (ip4[0] == 100 && ip4[1] == 100 && ip4[2] == 100 && ip4[3] == 200)
	}
	// IPv6 IMDS (fd00:ec2::254, fd00:c1::a9fe:a9fe) and link-local fe80::/10
	return ip.IsLinkLocalUnicast() || isULAIP(ip)
}

func isCGNATIP(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func isULAIP(ip net.IP) bool {
	ip16 := ip.To16()
	return ip16 != nil && ip.To4() == nil && (ip16[0]&0xfe) == 0xfc
}

func (p *GuardrailProxy) authorizeLoopbackRequest(r *http.Request) bool {
	expected := strings.TrimSpace(p.cfg.ProxyToken)
	if expected == "" {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("X-SRE-Proxy-Token"))
	if provided == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-Api-Key"))
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (p *GuardrailProxy) authorizeGitOpsRequest(r *http.Request) bool {
	expected := strings.TrimSpace(p.cfg.ProxyToken)
	if expected == "" {
		return true
	}
	if p.authorizeLoopbackRequest(r) {
		return true
	}
	if _, pass, ok := r.BasicAuth(); ok {
		return subtle.ConstantTimeCompare([]byte(pass), []byte(expected)) == 1
	}
	return false
}

func (p *GuardrailProxy) readKubeToken() string {
	path := strings.TrimSpace(p.cfg.KubeTokenFile)
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (p *GuardrailProxy) sanitizeHTTPResponse(resp *http.Response) error {
	if resp == nil || resp.Body == nil || resp.ContentLength < 0 || resp.ContentLength > maxProxyBodyBytes {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "json") && !strings.Contains(ct, "text") && !strings.Contains(ct, "yaml") {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyBodyBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}
	if len(body) > maxProxyBodyBytes {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}
	sanitized := []byte(p.redactor.SanitizeText(string(body)))
	resp.Body = io.NopCloser(bytes.NewReader(sanitized))
	resp.ContentLength = int64(len(sanitized))
	resp.Header.Set("Content-Length", strconv.Itoa(len(sanitized)))
	return nil
}

// validateGitReceivePackRefs inspects the pkt-line header lines in a git
// smart-HTTP git-receive-pack POST body and enforces that ONLY feature
// branches prefixed by branchPrefix are pushed (blocking main/master/deletes).
func validateGitReceivePackRefs(body []byte, baseBranch, branchPrefix string) (bool, string) {
	if len(body) < 4 {
		return false, "empty or malformed git-receive-pack payload"
	}
	pos := 0
	foundRef := false
	for pos+4 <= len(body) {
		lenHex := string(body[pos : pos+4])
		if lenHex == "0000" {
			break
		}
		pktLen, err := strconv.ParseInt(lenHex, 16, 32)
		if err != nil || pktLen < 4 || pos+int(pktLen) > len(body) {
			break
		}
		line := string(body[pos+4 : pos+int(pktLen)])
		pos += int(pktLen)
		if nul := strings.IndexByte(line, 0); nul >= 0 {
			line = line[:nul]
		}
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		foundRef = true
		newOID := fields[1]
		refName := fields[2]
		if strings.Trim(newOID, "0") == "" {
			return false, fmt.Sprintf("deleting remote branch %q is forbidden", refName)
		}
		if !strings.HasPrefix(refName, "refs/heads/") {
			return false, fmt.Sprintf("pushing non-branch ref %q is forbidden", refName)
		}
		branch := strings.TrimPrefix(refName, "refs/heads/")
		if branch == baseBranch || isProtectedBranch(branch) {
			return false, fmt.Sprintf("direct push to protected branch %q is forbidden", branch)
		}
		if branchPrefix != "" && !strings.HasPrefix(branch, branchPrefix) {
			return false, fmt.Sprintf("push branch %q must use prefix %q", branch, branchPrefix)
		}
	}
	if !foundRef {
		return false, "no valid branch ref update found in git-receive-pack payload"
	}
	return true, ""
}

func isProtectedBranch(branch string) bool {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "main", "master", "prod", "production":
		return true
	default:
		return false
	}
}

func parseOwnerRepo(repoPath string) (string, string, error) {
	cleaned := strings.Trim(strings.TrimSuffix(strings.TrimSpace(repoPath), ".git"), "/")
	parts := strings.Split(cleaned, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("cannot extract owner/repo from GitOps URL path %q", repoPath)
	}
	return parts[len(parts)-2], parts[len(parts)-1], nil
}

func deriveGitOpsAPIBase(repoURL *url.URL) *url.URL {
	if repoURL == nil {
		return nil
	}
	host := strings.ToLower(repoURL.Hostname())
	if host == "github.com" {
		u, _ := url.Parse("https://api.github.com")
		return u
	}
	u := *repoURL
	u.Path = "/api/v1"
	u.RawQuery = ""
	u.Fragment = ""
	return &u
}

func isUpgradeRequest(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("Upgrade")) != "" ||
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

func (p *GuardrailProxy) proxyErrorHandler(component string) func(http.ResponseWriter, *http.Request, error) {
	return func(rw http.ResponseWriter, req *http.Request, err error) {
		safeErr := p.redactor.SanitizeText(err.Error())
		method := ""
		if req != nil {
			method = req.Method
		}
		log.Printf("guardrail-proxy %s upstream error method=%s: %s", component, method, safeErr)
		writeProxyError(rw, http.StatusBadGateway, safeErr)
	}
}

func writeProxyError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind":    "Status",
		"status":  "Failure",
		"code":    status,
		"message": msg,
	})
}

// RunGuardrailProxyFromEnv starts the guardrail proxy configured via environment
// variables (used by the sidecar container inside sandbox Jobs).
func RunGuardrailProxyFromEnv(ctx context.Context) error {
	phase := Phase(strings.ToLower(strings.TrimSpace(os.Getenv("SRE_AGENT_PHASE"))))
	if phase != PhaseApply {
		phase = PhasePlan
	}
	var allowedHosts []string
	for _, item := range strings.Split(os.Getenv("SRE_ALLOWED_EGRESS_HOSTS"), ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			allowedHosts = append(allowedHosts, trimmed)
		}
	}
	var allowedNS []string
	for _, item := range strings.Split(os.Getenv("SRE_ALLOWED_TARGET_NAMESPACES"), ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			allowedNS = append(allowedNS, trimmed)
		}
	}
	proxy, err := NewGuardrailProxy(GuardrailProxyConfig{
		Phase:                  phase,
		ProxyToken:             os.Getenv("SRE_PROXY_TOKEN"),
		KubeAPIServerURL:       os.Getenv("SRE_KUBE_APISERVER_URL"),
		OpenAIEndpoint:         os.Getenv("OPENAI_API_ENDPOINT"),
		OpenAIAPIKey:           os.Getenv("OPENAI_API_KEY"),
		GitOpsRepoURL:          os.Getenv("SRE_GITOPS_REPO_URL"),
		GitOpsBaseBranch:       os.Getenv("SRE_GITOPS_BASE_BRANCH"),
		GitOpsBranchPrefix:     os.Getenv("SRE_GITOPS_BRANCH_PREFIX"),
		GitOpsROToken:          os.Getenv("GITOPS_RO_TOKEN"),
		GitOpsToken:            os.Getenv("GITOPS_TOKEN"),
		UpstreamEgressProxyURL: os.Getenv("SRE_EGRESS_PROXY_URL"),
		AllowedEgressHosts:     allowedHosts,
		AllowedNamespaces:      allowedNS,
	})
	if err != nil {
		return err
	}
	return proxy.Start(ctx)
}

// RunGuardrailProxyHealthcheck verifies that the local guardrail-proxy loopback
// /healthz endpoint is responding with HTTP 200 inside the pod network namespace.
func RunGuardrailProxyHealthcheck(ctx context.Context, rawURL string) error {
	target := strings.TrimSpace(rawURL)
	if target == "" {
		target = strings.TrimSpace(os.Getenv("SRE_KUBE_PROXY_HEALTHCHECK_URL"))
	}
	if target == "" {
		target = fmt.Sprintf("http://127.0.0.1:%d/healthz", GuardrailKubePort)
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid guardrail-proxy healthcheck URL %q", target)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hcCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(hcCtx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("guardrail-proxy healthcheck %s returned status %d", target, resp.StatusCode)
	}
	return nil
}

func generateLoopbackTLSConfig() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-time.Hour)
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "127.0.0.1",
		},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:              []string{"localhost"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  key,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

type peekTLSListener struct {
	net.Listener
	tlsCfg *tls.Config
	conns  chan net.Conn
	errs   chan error
	done   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

func newPeekTLSListener(inner net.Listener, tlsCfg *tls.Config) *peekTLSListener {
	pl := &peekTLSListener{
		Listener: inner,
		tlsCfg:   tlsCfg,
		conns:    make(chan net.Conn, 64),
		errs:     make(chan error, 1),
		done:     make(chan struct{}),
	}
	go pl.acceptLoop()
	return pl
}

func (l *peekTLSListener) acceptLoop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errs <- err:
			default:
			}
			l.once.Do(func() {
				close(l.done)
			})
			l.wg.Wait()
			close(l.conns)
			for c := range l.conns {
				_ = c.Close()
			}
			return
		}
		l.wg.Add(1)
		go func(conn net.Conn) {
			defer l.wg.Done()
			l.dispatch(conn)
		}(c)
	}
}

func (l *peekTLSListener) dispatch(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		_ = c.Close()
		return
	}
	pc := &peekedConn{Conn: c, r: br}
	var out net.Conn = pc
	if first[0] == 0x16 {
		out = tls.Server(pc, l.tlsCfg)
	}
	select {
	case l.conns <- out:
	case <-l.done:
		_ = out.Close()
	}
}

func (l *peekTLSListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.conns:
		if ok {
			return c, nil
		}
		select {
		case err := <-l.errs:
			return nil, err
		default:
			return nil, net.ErrClosed
		}
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *peekTLSListener) Close() error {
	l.once.Do(func() {
		close(l.done)
	})
	return l.Listener.Close()
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}
