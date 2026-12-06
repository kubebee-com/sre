package notifier

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/scanner"
	"github.com/kubebee-com/sre/pkg/triage"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func makeInvestigatedProposal(id string) *remediation.Proposal {
	now := time.Now().UTC()
	return &remediation.Proposal{
		ID:                    id,
		IssueID:               "issue-" + id,
		Namespace:             "payments",
		Kind:                  "Deployment",
		Name:                  "checkout-api",
		Revision:              1,
		SolutionRevision:      1,
		InvestigationComplete: true,
		CreatedAt:             now,
		UpdatedAt:             now,
		Status:                remediation.StatusPending,
		Diagnosis: &triage.Diagnosis{
			IssueID:         "issue-" + id,
			Summary:         "checkout-api OOMKilled due to JVM heap exceeding 512Mi container limit",
			RootCause:       "Container memory limit 512Mi is lower than configured Xmx 768m after v2.4.1 release.",
			Severity:        scanner.SeverityHigh,
			RemediationPlan: "Update checkout-api memory limit to 1024Mi in GitOps deployment manifest.",
			ActionType:      triage.ActionAgentRemediation,
			ProposedCommand: "kubectl -n payments set resources deployment/checkout-api --limits=memory=1024Mi",
			ConfidenceScore: 0.93,
			ProviderName:    "claude",
			AgentHarness:    "codex",
			SandboxRuntime:  "gvisor",
		},
	}
}

func TestBarkNotifierGatesUninvestigatedProposals(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	bn := NewBarkNotifier(BarkOptions{
		URL:                  server.URL + "/device-secret-9999",
		PublicURL:            "https://sre.kubeb.com",
		allowLoopbackForTest: true,
	})

	cases := []struct {
		name     string
		proposal *remediation.Proposal
	}{
		{name: "nil proposal", proposal: nil},
		{
			name: "investigation_complete false even with provider",
			proposal: func() *remediation.Proposal {
				p := makeInvestigatedProposal("prop-incomplete")
				p.InvestigationComplete = false
				return p
			}(),
		},
		{
			name: "rule-based fallback before AI investigation",
			proposal: func() *remediation.Proposal {
				p := makeInvestigatedProposal("prop-rule")
				p.Diagnosis.ProviderName = triage.RuleBasedProviderName
				p.Diagnosis.AgentHarness = ""
				p.Diagnosis.GitOpsPatch = ""
				return p
			}(),
		},
		{
			name: "noop provider without harness",
			proposal: func() *remediation.Proposal {
				p := makeInvestigatedProposal("prop-noop")
				p.Diagnosis.ProviderName = triage.NoOpProviderName
				p.Diagnosis.AgentHarness = ""
				return p
			}(),
		},
		{
			name: "missing root cause",
			proposal: func() *remediation.Proposal {
				p := makeInvestigatedProposal("prop-no-root")
				p.Diagnosis.RootCause = "   "
				return p
			}(),
		},
		{
			name: "missing proposed solution",
			proposal: func() *remediation.Proposal {
				p := makeInvestigatedProposal("prop-no-plan")
				p.Diagnosis.RemediationPlan = ""
				p.Diagnosis.ProposedCommand = ""
				p.Diagnosis.ProposedCommands = nil
				p.Diagnosis.GitOpsPatch = ""
				return p
			}(),
		},
		{
			name: "non-pending status",
			proposal: func() *remediation.Proposal {
				p := makeInvestigatedProposal("prop-approved")
				p.Status = remediation.StatusApproved
				return p
			}(),
		},
	}

	for _, tc := range cases {
		err := bn.NotifyProposalCreated(context.Background(), tc.proposal)
		if !errors.Is(err, ErrProposalNotReadyForBark) {
			t.Fatalf("%s: NotifyProposalCreated() error = %v, want ErrProposalNotReadyForBark", tc.name, err)
		}
	}
	if calls != 0 {
		t.Fatalf("expected 0 Bark HTTP pushes for gated proposals, got %d", calls)
	}
}

func TestBarkNotifierSendsPushWithDeepLinkMultiKeysAndRedactsSecrets(t *testing.T) {
	type capturedReq struct {
		Path string
		Body map[string]interface{}
	}
	var captured []capturedReq

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		captured = append(captured, capturedReq{Path: r.URL.Path, Body: payload})
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	deviceKeyInline := "bark_inline_secret_1234"
	deviceKeyExtra := "bark_extra_secret_5678"
	apiSecret := "sk-live-secret-leak-9999"

	bn := NewBarkNotifier(BarkOptions{
		URL:                  server.URL + "/" + deviceKeyInline,
		DeviceKeys:           []string{deviceKeyExtra},
		Group:                "Prod Alerts",
		Sound:                "bell",
		PublicURL:            "https://sre.kubeb.com/console?token=" + apiSecret + "#frag",
		SecretValues:         []string{apiSecret},
		allowLoopbackForTest: true,
	})

	masked := bn.MaskedURL()
	if strings.Contains(masked, deviceKeyInline) || strings.Contains(masked, deviceKeyExtra) {
		t.Fatalf("MaskedURL() leaked full device key: %q", masked)
	}
	if !strings.Contains(masked, "•••1234") || !strings.Contains(masked, "•••5678") {
		t.Fatalf("MaskedURL() missing masked suffix: %q", masked)
	}

	p := makeInvestigatedProposal("prop-1796439838089659049-2-826518f0ce6bfaf3")
	p.Diagnosis.Summary += " bearer=" + apiSecret
	if err := bn.NotifyProposalCreated(context.Background(), p); err != nil {
		t.Fatalf("NotifyProposalCreated() error = %v", err)
	}

	if len(captured) != 2 {
		t.Fatalf("expected 2 fanned-out Bark requests, got %d", len(captured))
	}
	for idx, expectedKey := range []string{deviceKeyInline, deviceKeyExtra} {
		req := captured[idx]
		if req.Path != "/push" {
			t.Fatalf("request %d path = %q, want /push", idx, req.Path)
		}
		if req.Body["device_key"] != expectedKey {
			t.Fatalf("request %d device_key = %v, want %s", idx, req.Body["device_key"], expectedKey)
		}
		if req.Body["group"] != "Prod Alerts" || req.Body["sound"] != "bell" {
			t.Fatalf("request %d group/sound = %v / %v", idx, req.Body["group"], req.Body["sound"])
		}
		gotURL, _ := req.Body["url"].(string)
		wantURL := "https://sre.kubeb.com/console/proposals/prop-1796439838089659049-2-826518f0ce6bfaf3"
		if gotURL != wantURL {
			t.Fatalf("request %d url = %q, want %q", idx, gotURL, wantURL)
		}
		if strings.Contains(gotURL, apiSecret) {
			t.Fatalf("request %d url leaked secret: %q", idx, gotURL)
		}
		bodyText, _ := req.Body["body"].(string)
		if strings.Contains(bodyText, apiSecret) {
			t.Fatalf("request %d body leaked secret: %q", idx, bodyText)
		}
		if !strings.Contains(bodyText, "Root Cause:") || !strings.Contains(bodyText, "Solution:") {
			t.Fatalf("request %d body missing root cause / solution: %q", idx, bodyText)
		}
	}
}

func TestBarkNotifierAESCBCPayloadEncryption(t *testing.T) {
	encKey := "0123456789abcdef" // 16-byte AES-128 key
	encIV := "fedcba9876543210"  // 16-byte IV
	var outer map[string]string

	bn := NewBarkNotifier(BarkOptions{
		URL:           "http://bark.bark.svc.cluster.local:8080",
		DeviceKeys:    []string{"device-key-e2e-4321"},
		PublicURL:     "https://sre.kubeb.com",
		EncryptionKey: encKey,
		EncryptionIV:  encIV,
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != "http://bark.bark.svc.cluster.local:8080/push" {
				t.Fatalf("unexpected Bark endpoint URL: %s", r.URL.String())
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if err := json.Unmarshal(raw, &outer); err != nil {
				t.Fatalf("unmarshal outer body: %v", err)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"code":200}`)),
				Header:     make(http.Header),
			}, nil
		}),
	})

	p := makeInvestigatedProposal("prop-enc-1")
	if err := bn.NotifyProposalCreated(context.Background(), p); err != nil {
		t.Fatalf("NotifyProposalCreated() error = %v", err)
	}

	if outer["device_key"] != "device-key-e2e-4321" || outer["iv"] != encIV || outer["ciphertext"] == "" {
		t.Fatalf("unexpected encrypted envelope: %#v", outer)
	}
	if _, hasPlainTitle := outer["title"]; hasPlainTitle {
		t.Fatalf("plaintext title leaked outside ciphertext: %#v", outer)
	}

	rawCipher, err := base64.StdEncoding.DecodeString(outer["ciphertext"])
	if err != nil {
		t.Fatalf("decode ciphertext base64: %v", err)
	}
	block, err := aes.NewCipher([]byte(encKey))
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	decrypted := make([]byte, len(rawCipher))
	cipher.NewCBCDecrypter(block, []byte(encIV)).CryptBlocks(decrypted, rawCipher)
	pad := int(decrypted[len(decrypted)-1])
	if pad <= 0 || pad > aes.BlockSize || pad > len(decrypted) {
		t.Fatalf("invalid PKCS7 padding byte %d", pad)
	}
	decrypted = decrypted[:len(decrypted)-pad]

	var inner barkMessage
	if err := json.Unmarshal(decrypted, &inner); err != nil {
		t.Fatalf("unmarshal decrypted inner bark payload: %v", err)
	}
	if inner.URL != "https://sre.kubeb.com/proposals/prop-enc-1" {
		t.Fatalf("decrypted deep link = %q, want https://sre.kubeb.com/proposals/prop-enc-1", inner.URL)
	}
	if !strings.Contains(inner.Body, "OOMKilled") || !strings.Contains(inner.Body, "1024Mi") {
		t.Fatalf("decrypted body missing diagnosis details: %q", inner.Body)
	}
}

func TestBarkNotifierSSRFAllowlistAndRedirectBlocking(t *testing.T) {
	unsafeURLs := []string{
		"http://169.254.169.254/latest/meta-data",
		"https://127.0.0.1/key-1234",
		"http://localhost:8080/key-1234",
		"https://evil.example.com/key-1234",
		"https://bark.kubeb.com.evil.com/key-1234",
		"https://user:pass@api.day.app/key-1234",
		"https://0x7f000001/key-1234",
		"https://2130706433/key-1234",
		"http://api.day.app/key-1234",
		"http://unauthorized-service.default.svc.cluster.local/key-1234",
	}

	for _, bad := range unsafeURLs {
		bn := NewBarkNotifier(BarkOptions{URL: bad, PublicURL: "https://sre.kubeb.com"})
		err := bn.NotifyProposalCreated(context.Background(), makeInvestigatedProposal("prop-ssrf"))
		if !errors.Is(err, ErrInvalidBarkURL) {
			t.Fatalf("URL %q: got error %v, want ErrInvalidBarkURL", bad, err)
		}
	}

	// Internal HTTP service allowlist succeeds at validation layer while non-allowlisted fails.
	internal := NewBarkNotifier(BarkOptions{
		URL:        "http://bark-server.quantvibe.svc.cluster.local:8080",
		DeviceKeys: []string{"internal-key-9999"},
		PublicURL:  "https://sre.kubeb.com",
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
		}),
	})
	if err := internal.NotifyProposalCreated(context.Background(), makeInvestigatedProposal("prop-internal")); err != nil {
		t.Fatalf("internal allowlisted Bark target failed: %v", err)
	}

	// Redirect blocking: server returns 302 Location -> IMDS; client MUST NOT follow it.
	redirectHits := 0
	imdsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("redirect target must never be requested, got %s", r.URL.String())
	}))
	defer imdsServer.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits++
		http.Redirect(w, r, imdsServer.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	bnRedirect := NewBarkNotifier(BarkOptions{
		URL:                  redirector.URL + "/devkey-1234",
		PublicURL:            "https://sre.kubeb.com",
		allowLoopbackForTest: true,
	})
	if err := bnRedirect.SendTestNotification(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect error without following redirect, got %v", err)
	}
	if redirectHits != 1 {
		t.Fatalf("expected 1 hit to initial endpoint, got %d", redirectHits)
	}

	// Atomic SetConfig keeps prior valid config when updated URL fails SSRF validation.
	if err := internal.SetBarkURL("https://evil.invalid/bad-key"); !errors.Is(err, ErrInvalidBarkURL) {
		t.Fatalf("SetBarkURL unsafe URL = %v, want ErrInvalidBarkURL", err)
	}
	if err := internal.SendTestNotification(context.Background(), ""); err != nil {
		t.Fatalf("existing Bark target should stay intact after rejected SetBarkURL: %v", err)
	}
}

func TestBarkNotifierBaseServerWithoutKeysGracefulPreconfigAndProxyURL(t *testing.T) {
	// Preconfiguring https://bark.kubeb.com (or in-cluster http://bark.bark.svc.cluster.local:8080) without device keys yet stays error-free and non-delivering.
	preconfInternal := NewBarkNotifier(BarkOptions{
		URL:       "http://bark.bark.svc.cluster.local:8080",
		PublicURL: "https://sre.kubeb.com",
	})
	if preconfInternal.HasBarkConfig() {
		t.Fatal("HasBarkConfig() = true for in-cluster Bark without keys")
	}
	if preconfInternal.PreconfiguredServerURL() != "http://bark.bark.svc.cluster.local:8080" {
		t.Fatalf("PreconfiguredServerURL() = %q, want http://bark.bark.svc.cluster.local:8080", preconfInternal.PreconfiguredServerURL())
	}

	preconf := NewBarkNotifier(BarkOptions{
		URL:       "https://bark.kubeb.com",
		ProxyURL:  "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
		PublicURL: "https://sre.kubeb.com",
	})
	if preconf.HasBarkConfig() {
		t.Fatal("HasBarkConfig() = true when no device keys are configured yet")
	}
	if preconf.PreconfiguredServerURL() != "https://bark.kubeb.com" {
		t.Fatalf("PreconfiguredServerURL() = %q, want https://bark.kubeb.com", preconf.PreconfiguredServerURL())
	}
	if preconf.MaskedURL() != "" || len(preconf.MaskedTargets()) != 0 {
		t.Fatalf("awaiting-keys preconfigured notifier should not report active MaskedTargets/MaskedURL, got %q / %v", preconf.MaskedURL(), preconf.MaskedTargets())
	}
	if secrets := ExtractBarkURLSecrets("https://bark.kubeb.com, http://bark.bark.svc.cluster.local:8080/secret-device-key-77"); len(secrets) != 1 || secrets[0] != "secret-device-key-77" {
		t.Fatalf("ExtractBarkURLSecrets = %v, want [secret-device-key-77]", secrets)
	}
	if preconf.MaskedProxyURL() != "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888" {
		t.Fatalf("MaskedProxyURL() = %q", preconf.MaskedProxyURL())
	}
	// NotifyProposalCreated returns nil (no error spam) even if proposal isn't notified.
	if err := preconf.NotifyProposalCreated(context.Background(), makeInvestigatedProposal("prop-preconf")); err != nil {
		t.Fatalf("NotifyProposalCreated() without device keys error = %v, want nil", err)
	}
	if err := preconf.SendTestNotification(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "device keys") {
		t.Fatalf("SendTestNotification() without device keys = %v, want actionable key error", err)
	}

	// Adding device keys via UpdateConfig activates delivery while keeping preconfigured server URL and proxy URL.
	var pushedURL string
	preconfWithTransport := NewBarkNotifier(BarkOptions{
		URL:       "https://bark.kubeb.com",
		ProxyURL:  "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
		PublicURL: "https://sre.kubeb.com",
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			pushedURL = r.URL.String()
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"code":200}`)), Header: make(http.Header)}, nil
		}),
	})
	if err := preconfWithTransport.UpdateConfig(BarkConfigPatch{
		DeviceKeys: &[]string{"device-home-1234"},
	}); err != nil {
		t.Fatalf("UpdateConfig(device_keys) error = %v", err)
	}
	if !preconfWithTransport.HasBarkConfig() {
		t.Fatal("HasBarkConfig() = false after adding device keys")
	}
	if err := preconfWithTransport.NotifyProposalCreated(context.Background(), makeInvestigatedProposal("prop-home-lan")); err != nil {
		t.Fatalf("NotifyProposalCreated() after UpdateConfig error = %v", err)
	}
	if pushedURL != "https://bark.kubeb.com/push" {
		t.Fatalf("pushed URL = %q, want https://bark.kubeb.com/push", pushedURL)
	}

	// Explicit HTTP proxy routing test against a local CONNECT/HTTP proxy server.
	var connectHost string
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHost = r.Host
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxyServer.Close()

	proxied := NewBarkNotifier(BarkOptions{
		URL:                  "https://bark.kubeb.com/device-proxy-9999",
		ProxyURL:             proxyServer.URL,
		PublicURL:            "https://sre.kubeb.com",
		allowLoopbackForTest: true,
	})
	_ = proxied.SendTestNotification(context.Background(), "")
	if connectHost != "bark.kubeb.com:443" {
		t.Fatalf("proxy CONNECT host = %q, want bark.kubeb.com:443", connectHost)
	}

	// Cluster service proxy variants (.svc.cluster.local, .svc, short service name) must succeed.
	for _, okProxy := range []string{
		"http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
		"http://vpn-gateway-home.home-egress-gateway.svc:8888",
		"http://vpn-gateway-home:8888",
	} {
		n := NewBarkNotifier(BarkOptions{
			URL:      "https://bark.kubeb.com",
			ProxyURL: okProxy,
		})
		if n.PreconfiguredServerURL() != "https://bark.kubeb.com" {
			t.Fatalf("ProxyURL %q rejected preconfigured server: PreconfiguredServerURL() = %q", okProxy, n.PreconfiguredServerURL())
		}
		if n.MaskedProxyURL() != okProxy {
			t.Fatalf("ProxyURL %q: MaskedProxyURL() = %q", okProxy, n.MaskedProxyURL())
		}
	}

	// Unsafe proxy URLs (including non-cluster .local mDNS) are rejected fail-closed.
	for _, badProxy := range []string{
		"http://169.254.169.254:8080",
		"http://127.0.0.1:8888",
		"http://localhost:8888",
		"http://printer.local:8888",
		"http://svc.cluster.local:8888",
		"http://evil.example.com:8888",
		"https://user:pass@proxy.example.com:8888",
		"socks5://vpn-gateway-home.home-egress-gateway.svc.cluster.local:1080",
	} {
		badNotifier := NewBarkNotifier(BarkOptions{
			URL:      "https://bark.kubeb.com/device-key-9999",
			ProxyURL: badProxy,
		})
		if err := badNotifier.NotifyProposalCreated(context.Background(), makeInvestigatedProposal("prop-bad-proxy")); !errors.Is(err, ErrInvalidBarkProxyURL) {
			t.Fatalf("ProxyURL %q: got error %v, want ErrInvalidBarkProxyURL", badProxy, err)
		}
	}
}

func TestBarkNotifierMasksMultiSegmentProxyPathsAndErrors(t *testing.T) {
	const (
		pathTenant   = "tenant-secret-alpha"
		pathToken    = "device-token-secret-9999"
		overridePath = "override-proxy-secret-4321"
	)
	bn := NewBarkNotifier(BarkOptions{
		URL:               "https://bark.kubeb.com/" + pathTenant + "/" + pathToken,
		PublicURL:         "https://sre.kubeb.com",
		AllowedHTTPSHosts: []string{"bark.kubeb.com"},
		HTTPTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("dial failed to " + r.URL.String())
		}),
	})

	targets := bn.MaskedTargets()
	if len(targets) != 1 || targets[0] != "https://bark.kubeb.com/•••" {
		t.Fatalf("MaskedTargets() = %#v, want [https://bark.kubeb.com/•••]", targets)
	}
	maskedURL := bn.MaskedURL()
	if maskedURL != "https://bark.kubeb.com/•••" {
		t.Fatalf("MaskedURL() = %q, want https://bark.kubeb.com/•••", maskedURL)
	}
	for _, secret := range []string{pathTenant, pathToken} {
		if strings.Contains(maskedURL, secret) {
			t.Fatalf("MaskedURL() leaked %q: %q", secret, maskedURL)
		}
	}

	if err := bn.SendTestNotification(context.Background(), ""); err == nil {
		t.Fatal("expected dispatch failure")
	} else {
		for _, secret := range []string{pathTenant, pathToken} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("SendTestNotification() error leaked %q: %s", secret, err.Error())
			}
		}
		if !strings.Contains(err.Error(), "https://bark.kubeb.com/•••") {
			t.Fatalf("SendTestNotification() error missing masked host prefix: %s", err.Error())
		}
	}

	if err := bn.SendTestNotification(context.Background(), "https://bark.kubeb.com/proxy/"+overridePath); err == nil {
		t.Fatal("expected override dispatch failure")
	} else if strings.Contains(err.Error(), overridePath) || strings.Contains(err.Error(), "/proxy/") {
		t.Fatalf("override SendTestNotification() error leaked path/secret: %s", err.Error())
	}
}
