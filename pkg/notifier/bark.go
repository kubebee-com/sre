package notifier

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kubebee-com/sre/pkg/remediation"
	"github.com/kubebee-com/sre/pkg/sanitizer"
	"github.com/kubebee-com/sre/pkg/triage"
)

const (
	defaultBarkGroup    = "Kubebee SRE"
	defaultBarkSound    = "minuet"
	maxBarkPayloadBytes = 64 * 1024
	maxBarkTitleRunes   = 160
	maxBarkBodyRunes    = 1800
)

var (
	defaultBarkHTTPSHosts = []string{
		"api.day.app",
		"bark.kubeb.com",
	}
	defaultBarkInternalHosts = []string{
		"bark",
		"bark.bark",
		"bark.bark.svc.cluster.local",
		"bark-server",
		"quant-bark-server",
		"bark-server.quantvibe",
		"bark-server.quantvibe.svc.cluster.local",
	}

	// ErrProposalNotReadyForBark is returned when a proposal lacks completed AI investigation
	// or a concrete root cause and proposed solution.
	ErrProposalNotReadyForBark = errors.New("proposal is not ready for bark notification")
	// ErrInvalidBarkURL is returned when a Bark target fails host/scheme/SSRF validation.
	ErrInvalidBarkURL = errors.New("bark URL is not allowed")
	// ErrInvalidBarkProxyURL is returned when a Bark proxy URL fails scheme/host/SSRF validation.
	ErrInvalidBarkProxyURL = errors.New("bark proxy URL is not allowed")
)

// BarkOptions configures a BarkNotifier instance.
type BarkOptions struct {
	URL                  string
	DeviceKeys           []string
	ProxyURL             string
	Group                string
	Sound                string
	PublicURL            string
	EncryptionKey        string
	EncryptionIV         string
	AllowedHTTPSHosts    []string
	AllowedInternalHosts []string
	SecretValues         []string
	HTTPTransport        http.RoundTripper
	allowLoopbackForTest bool
}

type barkTarget struct {
	endpointURL string
	deviceKey   string
	host        string
	internal    bool
}

// BarkNotifier dispatches SSRF-validated, redacted, optionally AES-CBC encrypted Bark push
// alerts only after full AI investigation completes.
type BarkNotifier struct {
	mu                   sync.RWMutex
	rawURL               string
	deviceKeys           []string
	proxyURL             string
	baseServers          []string
	group                string
	sound                string
	publicURL            string
	publicURLError       error
	encryptionKey        string
	encryptionIV         string
	allowedHTTPSHosts    []string
	allowedInternalHosts []string
	targets              []barkTarget
	configErr            error
	secretValues         []string
	client               *http.Client
	httpTransport        http.RoundTripper
	redactor             *sanitizer.Redactor
	allowLoopbackForTest bool
	randReader           io.Reader
}

// NewBarkNotifier builds a BarkNotifier with fail-closed SSRF and encryption validation.
func NewBarkNotifier(opts BarkOptions) *BarkNotifier {
	notifier := &BarkNotifier{
		group:                defaultBarkGroup,
		sound:                defaultBarkSound,
		allowLoopbackForTest: opts.allowLoopbackForTest,
		randReader:           rand.Reader,
	}
	if err := notifier.applyOptions(opts, false); err != nil {
		// Preserve masked diagnostic state while staying fail-closed on delivery.
		notifier.mu.Lock()
		notifier.configErr = err
		notifier.mu.Unlock()
	}
	return notifier
}

// SetConfig atomically validates and replaces Bark delivery settings. A non-nil error leaves
// existing working targets intact.
func (n *BarkNotifier) SetConfig(opts BarkOptions) error {
	if n == nil {
		return fmt.Errorf("bark notifier is unavailable")
	}
	n.mu.RLock()
	opts.allowLoopbackForTest = opts.allowLoopbackForTest || n.allowLoopbackForTest
	n.mu.RUnlock()
	return n.applyOptions(opts, true)
}

// SetBarkURL updates Bark target URL(s) while preserving existing device keys, allowlists,
// encryption config, and metadata.
func (n *BarkNotifier) SetBarkURL(rawURL string) error {
	return n.UpdateConfig(BarkConfigPatch{
		URL:      &rawURL,
		ClearURL: strings.TrimSpace(rawURL) == "",
	})
}

// BarkConfigPatch updates selected Bark configuration fields while leaving omitted/blank
// secrets unchanged unless explicitly cleared.
type BarkConfigPatch struct {
	URL                  *string
	ClearURL             bool
	DeviceKeys           *[]string
	ClearDeviceKeys      bool
	ProxyURL             *string
	ClearProxyURL        bool
	Group                *string
	Sound                *string
	EncryptionKey        *string
	EncryptionIV         *string
	ClearEncryption      bool
	AllowedHTTPSHosts    *[]string
	AllowedInternalHosts *[]string
}

// UpdateConfig atomically validates and applies partial Bark settings updates.
func (n *BarkNotifier) UpdateConfig(patch BarkConfigPatch) error {
	if n == nil {
		return fmt.Errorf("bark notifier is unavailable")
	}
	n.mu.RLock()
	opts := BarkOptions{
		URL:                  n.rawURL,
		DeviceKeys:           append([]string(nil), n.deviceKeys...),
		ProxyURL:             n.proxyURL,
		Group:                n.group,
		Sound:                n.sound,
		PublicURL:            n.publicURL,
		EncryptionKey:        n.encryptionKey,
		EncryptionIV:         n.encryptionIV,
		AllowedHTTPSHosts:    append([]string(nil), n.allowedHTTPSHosts...),
		AllowedInternalHosts: append([]string(nil), n.allowedInternalHosts...),
		SecretValues:         append([]string(nil), n.secretValues...),
		HTTPTransport:        n.httpTransport,
		allowLoopbackForTest: n.allowLoopbackForTest,
	}
	n.mu.RUnlock()

	if patch.ClearURL {
		opts.URL = ""
	} else if patch.URL != nil && strings.TrimSpace(*patch.URL) != "" {
		opts.URL = strings.TrimSpace(*patch.URL)
	}
	if patch.ClearDeviceKeys {
		opts.DeviceKeys = nil
	} else if patch.DeviceKeys != nil && len(*patch.DeviceKeys) > 0 {
		opts.DeviceKeys = append([]string(nil), (*patch.DeviceKeys)...)
	}
	if patch.ClearProxyURL {
		opts.ProxyURL = ""
	} else if patch.ProxyURL != nil && strings.TrimSpace(*patch.ProxyURL) != "" {
		opts.ProxyURL = strings.TrimSpace(*patch.ProxyURL)
	}
	if patch.Group != nil {
		opts.Group = *patch.Group
	}
	if patch.Sound != nil {
		opts.Sound = *patch.Sound
	}
	if patch.ClearEncryption {
		opts.EncryptionKey = ""
		opts.EncryptionIV = ""
	} else {
		if patch.EncryptionKey != nil && *patch.EncryptionKey != "" {
			opts.EncryptionKey = *patch.EncryptionKey
		}
		if patch.EncryptionIV != nil && *patch.EncryptionIV != "" {
			opts.EncryptionIV = *patch.EncryptionIV
		}
	}
	if patch.AllowedHTTPSHosts != nil {
		opts.AllowedHTTPSHosts = append([]string(nil), (*patch.AllowedHTTPSHosts)...)
	}
	if patch.AllowedInternalHosts != nil {
		opts.AllowedInternalHosts = append([]string(nil), (*patch.AllowedInternalHosts)...)
	}
	return n.SetConfig(opts)
}

// HasBarkConfig reports whether any Bark delivery target with device key/endpoint is active.
func (n *BarkNotifier) HasBarkConfig() bool {
	if n == nil {
		return false
	}
	n.mu.RLock()
	configured := len(n.targets) > 0 && n.configErr == nil
	n.mu.RUnlock()
	return configured
}

// PreconfiguredServerURL returns the validated non-secret base server URL(s) when set
// (including when awaiting device keys), or empty if unconfigured/invalid.
func (n *BarkNotifier) PreconfiguredServerURL() string {
	if n == nil {
		return ""
	}
	n.mu.RLock()
	servers := append([]string(nil), n.baseServers...)
	n.mu.RUnlock()
	return strings.Join(servers, ", ")
}

// SecretValues returns configured Bark credentials, device keys, and URL secrets.
func (n *BarkNotifier) SecretValues() []string {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	rawURL := n.rawURL
	proxyURL := n.proxyURL
	keys := append([]string(nil), n.deviceKeys...)
	encKey := n.encryptionKey
	encIV := n.encryptionIV
	n.mu.RUnlock()

	var secrets []string
	secrets = append(secrets, keys...)
	if encKey != "" {
		secrets = append(secrets, encKey)
	}
	if encIV != "" {
		secrets = append(secrets, encIV)
	}
	secrets = append(secrets, ExtractBarkURLSecrets(rawURL)...)
	secrets = append(secrets, ExtractWebhookURLSecrets(proxyURL)...)
	return dedupStrings(secrets)
}

// MaskedProxyURL returns the redacted proxy URL display string when configured.
func (n *BarkNotifier) MaskedProxyURL() string {
	if n == nil {
		return ""
	}
	n.mu.RLock()
	raw := n.proxyURL
	redactor := n.redactorOrDefault()
	n.mu.RUnlock()
	if raw == "" {
		return ""
	}
	return redactor.SanitizeURL(raw)
}

// MaskedURL returns a redacted summary of configured Bark target hosts without device keys.
func (n *BarkNotifier) MaskedURL() string {
	targets := n.MaskedTargets()
	return strings.Join(targets, ", ")
}

// MaskedTargets returns redacted target labels suitable for API responses and logs.
func (n *BarkNotifier) MaskedTargets() []string {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	targets := append([]barkTarget(nil), n.targets...)
	baseServers := append([]string(nil), n.baseServers...)
	configErr := n.configErr
	rawURL := strings.TrimSpace(n.rawURL)
	keys := append([]string(nil), n.deviceKeys...)
	n.mu.RUnlock()

	if len(targets) > 0 {
		masked := make([]string, 0, len(targets))
		for _, target := range targets {
			masked = append(masked, maskBarkTarget(target))
		}
		return masked
	}
	if len(baseServers) > 0 && configErr == nil && len(keys) == 0 {
		return nil
	}
	if rawURL == "" && len(keys) == 0 {
		return nil
	}
	parts := splitBarkCSV(rawURL)
	masked := make([]string, 0, len(parts)+len(keys))
	for _, raw := range parts {
		if parsed, err := url.Parse(normalizeBarkScheme(raw)); err == nil && parsed != nil && parsed.Hostname() != "" {
			masked = append(masked, fmt.Sprintf("%s://%s/%s", parsed.Scheme, parsed.Host, "•••"))
		} else {
			masked = append(masked, "[REDACTED-BARK-URL]")
		}
	}
	if len(masked) == 0 && len(keys) > 0 {
		for _, key := range keys {
			masked = append(masked, maskBarkSecret(key))
		}
	}
	return masked
}

// Settings returns non-secret display metadata for status and config endpoints.
func (n *BarkNotifier) Settings() (group, sound string, encrypted bool, allowedHTTPS, allowedInternal []string) {
	if n == nil {
		return defaultBarkGroup, defaultBarkSound, false, append([]string(nil), defaultBarkHTTPSHosts...), append([]string(nil), defaultBarkInternalHosts...)
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.group, n.sound, n.encryptionKey != "", append([]string(nil), n.allowedHTTPSHosts...), append([]string(nil), n.allowedInternalHosts...)
}

// ValidateProposalReady verifies that p is pending approval and contains a completed AI
// investigation with non-empty root cause, summary, and concrete proposed remediation.
func ValidateProposalReady(p *remediation.Proposal) error {
	if p == nil {
		return fmt.Errorf("%w: proposal is required", ErrProposalNotReadyForBark)
	}
	if p.Status != remediation.StatusPending {
		return fmt.Errorf("%w: status is %s, want %s", ErrProposalNotReadyForBark, p.Status, remediation.StatusPending)
	}
	if !p.InvestigationComplete {
		return fmt.Errorf("%w: AI investigation is not complete", ErrProposalNotReadyForBark)
	}
	if p.Diagnosis == nil {
		return fmt.Errorf("%w: diagnosis is required", ErrProposalNotReadyForBark)
	}
	if strings.TrimSpace(p.Diagnosis.Summary) == "" {
		return fmt.Errorf("%w: summary is required", ErrProposalNotReadyForBark)
	}
	if strings.TrimSpace(p.Diagnosis.RootCause) == "" {
		return fmt.Errorf("%w: root cause is required", ErrProposalNotReadyForBark)
	}
	if !diagnosisHasProposedSolution(p.Diagnosis) {
		return fmt.Errorf("%w: concrete remediation plan or patch is required", ErrProposalNotReadyForBark)
	}
	if !diagnosisCompletedAIInvestigation(p.Diagnosis) {
		return fmt.Errorf("%w: full AI investigation has not completed", ErrProposalNotReadyForBark)
	}
	return nil
}

// NotifyProposalCreated dispatches Bark push notifications once AI investigation is complete.
func (n *BarkNotifier) NotifyProposalCreated(ctx context.Context, p *remediation.Proposal) error {
	if n == nil {
		return nil
	}
	targets, redactor, group, sound, encKey, encIV, client, publicURL, publicErr, configErr := n.snapshot()
	if configErr != nil {
		return configErr
	}
	if len(targets) == 0 {
		return nil
	}
	if err := ValidateProposalReady(p); err != nil {
		return err
	}
	if publicErr != nil {
		return publicErr
	}
	deepLink, err := barkProposalURL(publicURL, redactor, p.ID)
	if err != nil {
		return err
	}
	if prLink := strings.TrimSpace(redactor.SanitizeURL(p.PRURL)); prLink != "" {
		deepLink = prLink
	}

	sanitized := sanitizeBarkProposal(redactor, p)
	prefix := ""
	if p.SolutionRevision > 1 {
		prefix = fmt.Sprintf("[Rev %d] ", p.SolutionRevision)
	} else if p.Revision > 1 {
		prefix = "[Re-investigated] "
	}
	severity := strings.TrimSpace(string(sanitized.Diagnosis.Severity))
	if severity == "" {
		severity = "INFO"
	}
	title := truncateRunes(fmt.Sprintf("%s[%s] SRE: %s/%s", prefix, severity, sanitized.Kind, sanitized.Name), maxBarkTitleRunes)
	body := buildBarkProposalBody(sanitized)
	level := "active"
	if strings.EqualFold(severity, "CRITICAL") || strings.EqualFold(severity, "HIGH") {
		level = "timeSensitive"
	}

	return n.dispatchTargets(ctx, targets, redactor, client, barkMessage{
		Title:     title,
		Body:      body,
		Group:     group,
		Sound:     sound,
		Level:     level,
		URL:       deepLink,
		IsArchive: 1,
	}, encKey, encIV)
}

// NotifyPROpened sends a Bark push notification linking directly to an
// autonomously opened GitHub Pull Request so the operator can review & merge
// in one tap without requiring double approval.
func (n *BarkNotifier) NotifyPROpened(ctx context.Context, p *remediation.Proposal) error {
	if n == nil {
		return nil
	}
	targets, redactor, group, sound, encKey, encIV, client, publicURL, publicErr, configErr := n.snapshot()
	if configErr != nil {
		return configErr
	}
	if len(targets) == 0 {
		return nil
	}
	if p == nil {
		return fmt.Errorf("proposal is required")
	}
	prURL := strings.TrimSpace(redactor.SanitizeURL(p.PRURL))
	if prURL == "" {
		return fmt.Errorf("proposal PR URL is required")
	}
	sanitized := sanitizeBarkProposal(redactor, p)
	prTag := "PR"
	if sanitized.PRDraft {
		prTag = "Draft PR"
	}
	numSuffix := ""
	if sanitized.PRNumber > 0 {
		numSuffix = fmt.Sprintf(" #%d", sanitized.PRNumber)
	}
	title := truncateRunes(fmt.Sprintf("[%s%s] SRE: %s/%s", prTag, numSuffix, sanitized.Kind, sanitized.Name), maxBarkTitleRunes)

	var lines []string
	lines = append(lines, fmt.Sprintf("Target: %s/%s/%s", fallbackString(sanitized.Namespace, "cluster"), sanitized.Kind, sanitized.Name))
	if sanitized.PRRepo != "" || sanitized.PRBranch != "" {
		lines = append(lines, fmt.Sprintf("Repo: %s | Branch: %s", fallbackString(sanitized.PRRepo, "default"), sanitized.PRBranch))
	}
	if sanitized.Diagnosis != nil {
		if sanitized.Diagnosis.Summary != "" {
			lines = append(lines, "Summary: "+sanitized.Diagnosis.Summary)
		}
		if sanitized.Diagnosis.RootCause != "" {
			lines = append(lines, "Root cause: "+sanitized.Diagnosis.RootCause)
		}
		if sanitized.Diagnosis.VerificationPlan != "" {
			lines = append(lines, "Verify: "+sanitized.Diagnosis.VerificationPlan)
		}
	}
	lines = append(lines, "PR: "+prURL)
	if publicErr == nil && strings.TrimSpace(publicURL) != "" {
		if dashLink, err := barkProposalURL(publicURL, redactor, p.ID); err == nil && dashLink != "" {
			lines = append(lines, "Dashboard: "+dashLink)
		}
	}
	body := truncateRunes(strings.Join(lines, "\n"), maxBarkBodyRunes)

	level := "active"
	if sanitized.Diagnosis != nil && (sanitized.Diagnosis.Severity == "CRITICAL" || sanitized.Diagnosis.Severity == "HIGH") {
		level = "timeSensitive"
	}
	return n.dispatchTargets(ctx, targets, redactor, client, barkMessage{
		Title:     title,
		Body:      body,
		Group:     group,
		Sound:     sound,
		Level:     level,
		URL:       prURL,
		IsArchive: 1,
	}, encKey, encIV)
}

// NotifyExecutionResult sends Bark push feedback when a proposal finishes execution or fails.
func (n *BarkNotifier) NotifyExecutionResult(ctx context.Context, p *remediation.Proposal) error {
	if n == nil {
		return nil
	}
	targets, redactor, group, sound, encKey, encIV, client, publicURL, publicErr, configErr := n.snapshot()
	if configErr != nil {
		return configErr
	}
	if len(targets) == 0 {
		return nil
	}
	if p == nil || p.Diagnosis == nil {
		return fmt.Errorf("proposal diagnosis is required")
	}
	if publicErr != nil {
		return publicErr
	}
	deepLink, err := barkProposalURL(publicURL, redactor, p.ID)
	if err != nil {
		return err
	}
	if prLink := strings.TrimSpace(redactor.SanitizeURL(p.PRURL)); prLink != "" {
		deepLink = prLink
	}

	sanitized := sanitizeBarkProposal(redactor, p)
	statusLabel := "EXECUTED"
	level := "active"
	if sanitized.Status == remediation.StatusFailed {
		statusLabel = "FAILED"
		level = "timeSensitive"
	}
	title := truncateRunes(fmt.Sprintf("[%s] SRE %s: %s/%s", statusLabel, sanitized.Diagnosis.ActionType, sanitized.Kind, sanitized.Name), maxBarkTitleRunes)
	var lines []string
	lines = append(lines, fmt.Sprintf("Target: %s/%s/%s", fallbackString(sanitized.Namespace, "cluster"), sanitized.Kind, sanitized.Name))
	if sanitized.ExecutionResult != "" {
		lines = append(lines, fmt.Sprintf("Result: %s", sanitized.ExecutionResult))
	}
	if sanitized.ExecutionError != "" {
		lines = append(lines, fmt.Sprintf("Error: %s", sanitized.ExecutionError))
	}
	if sanitized.VerificationStatus != "" {
		verLine := fmt.Sprintf("Verification: %s", sanitized.VerificationStatus)
		if sanitized.VerificationError != "" {
			verLine += " (" + sanitized.VerificationError + ")"
		}
		lines = append(lines, verLine)
	}
	body := truncateRunes(strings.Join(lines, "\n"), maxBarkBodyRunes)

	return n.dispatchTargets(ctx, targets, redactor, client, barkMessage{
		Title:     title,
		Body:      body,
		Group:     group,
		Sound:     sound,
		Level:     level,
		URL:       deepLink,
		IsArchive: 1,
	}, encKey, encIV)
}

// SendTestNotification verifies Bark connectivity and SSRF allowlisting with a test push.
func (n *BarkNotifier) SendTestNotification(ctx context.Context, overrideURL string) error {
	if n == nil {
		return fmt.Errorf("bark notifier is unavailable")
	}
	targets, redactor, group, sound, encKey, encIV, client, publicURL, publicErr, configErr := n.snapshot()
	overrideURL = strings.TrimSpace(overrideURL)
	if overrideURL != "" {
		n.mu.RLock()
		keys := append([]string(nil), n.deviceKeys...)
		httpsHosts := append([]string(nil), n.allowedHTTPSHosts...)
		internalHosts := append([]string(nil), n.allowedInternalHosts...)
		allowLoopback := n.allowLoopbackForTest
		secrets := append([]string(nil), n.secretValues...)
		n.mu.RUnlock()

		resolved, parsedKeys, baseServers, err := resolveBarkTargets(overrideURL, keys, httpsHosts, internalHosts, allowLoopback)
		overrideRedactor := buildBarkRedactor(secrets, overrideURL, parsedKeys, encKey, encIV)
		if err != nil {
			if errors.Is(err, ErrInvalidBarkURL) {
				detail := strings.TrimPrefix(err.Error(), ErrInvalidBarkURL.Error())
				detail = strings.TrimPrefix(detail, ": ")
				if detail == "" {
					return ErrInvalidBarkURL
				}
				return fmt.Errorf("%w: %s", ErrInvalidBarkURL, SanitizeBarkErrorText(errors.New(detail), overrideRedactor, overrideURL))
			}
			return errors.New(SanitizeBarkErrorText(err, overrideRedactor, overrideURL))
		}
		if len(resolved) == 0 {
			if len(baseServers) > 0 {
				maskedServers := make([]string, 0, len(baseServers))
				for _, serverURL := range baseServers {
					maskedServers = append(maskedServers, overrideRedactor.SanitizeURL(serverURL))
				}
				return fmt.Errorf("bark device keys are required for %s", strings.Join(maskedServers, ", "))
			}
			return fmt.Errorf("no Bark targets resolved")
		}
		targets = resolved
		redactor = overrideRedactor
	} else {
		if configErr != nil {
			return configErr
		}
		if len(targets) == 0 {
			if base := n.PreconfiguredServerURL(); base != "" {
				return fmt.Errorf("bark device keys are required for %s", redactor.SanitizeURL(base))
			}
			return fmt.Errorf("no Bark targets configured")
		}
	}
	if publicErr != nil {
		return publicErr
	}

	link := publicURL
	if link == "" {
		link = "/"
	}
	return n.dispatchTargets(ctx, targets, redactor, client, barkMessage{
		Title:     "Kubebee SRE Bark Test",
		Body:      "Bark push notifications are connected and verified for approval alerts.",
		Group:     group,
		Sound:     sound,
		Level:     "active",
		URL:       link,
		IsArchive: 1,
	}, encKey, encIV)
}

type barkMessage struct {
	DeviceKey string `json:"device_key,omitempty"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Group     string `json:"group,omitempty"`
	Sound     string `json:"sound,omitempty"`
	Level     string `json:"level,omitempty"`
	URL       string `json:"url,omitempty"`
	IsArchive int    `json:"isArchive,omitempty"`
}

func (n *BarkNotifier) applyOptions(opts BarkOptions, atomic bool) error {
	group := strings.TrimSpace(opts.Group)
	if group == "" {
		group = defaultBarkGroup
	}
	sound := strings.TrimSpace(opts.Sound)
	if sound == "" {
		sound = defaultBarkSound
	}
	allowedHTTPS := normalizeHostAllowlist(opts.AllowedHTTPSHosts, opts.AllowedHTTPSHosts == nil, defaultBarkHTTPSHosts)
	allowedInternal := normalizeHostAllowlist(opts.AllowedInternalHosts, opts.AllowedInternalHosts == nil, defaultBarkInternalHosts)
	deviceKeys := normalizeNonEmptyList(opts.DeviceKeys)

	if err := validateBarkEncryption(opts.EncryptionKey, opts.EncryptionIV); err != nil {
		return err
	}

	rawSecrets := make([]string, 0, len(opts.SecretValues)+len(deviceKeys)+3)
	rawSecrets = append(rawSecrets, opts.SecretValues...)
	rawSecrets = append(rawSecrets, deviceKeys...)
	if opts.EncryptionKey != "" {
		rawSecrets = append(rawSecrets, opts.EncryptionKey)
	}
	if opts.EncryptionIV != "" {
		rawSecrets = append(rawSecrets, opts.EncryptionIV)
	}
	rawSecrets = append(rawSecrets, ExtractWebhookURLSecrets(opts.ProxyURL)...)
	prelimRedactor := buildBarkRedactor(rawSecrets, opts.URL, deviceKeys, opts.EncryptionKey, opts.EncryptionIV)

	normalizedPublicURL, publicURLError := normalizePublicURL(opts.PublicURL)
	if normalizedPublicURL != "" {
		normalizedPublicURL = prelimRedactor.SanitizeURL(normalizedPublicURL)
	}

	var targets []barkTarget
	var targetKeys []string
	var baseServers []string
	var configErr error
	parsedProxy, proxyErr := validateBarkProxyURL(opts.ProxyURL, opts.allowLoopbackForTest)
	if proxyErr != nil {
		configErr = proxyErr
	} else if strings.TrimSpace(opts.URL) != "" || len(deviceKeys) > 0 {
		var err error
		targets, targetKeys, baseServers, err = resolveBarkTargets(opts.URL, deviceKeys, allowedHTTPS, allowedInternal, opts.allowLoopbackForTest)
		if err != nil {
			configErr = err
		}
	}

	if atomic && configErr != nil {
		return configErr
	}
	if atomic && publicURLError != nil {
		return publicURLError
	}

	redactor := buildBarkRedactor(rawSecrets, opts.URL, targetKeys, opts.EncryptionKey, opts.EncryptionIV)
	client := newBarkHTTPClient(allowedHTTPS, allowedInternal, opts.allowLoopbackForTest, parsedProxy, opts.HTTPTransport)

	n.mu.Lock()
	n.rawURL = strings.TrimSpace(opts.URL)
	n.deviceKeys = deviceKeys
	n.proxyURL = strings.TrimSpace(opts.ProxyURL)
	n.baseServers = baseServers
	n.group = group
	n.sound = sound
	n.publicURL = normalizedPublicURL
	n.publicURLError = publicURLError
	n.encryptionKey = opts.EncryptionKey
	n.encryptionIV = opts.EncryptionIV
	n.allowedHTTPSHosts = allowedHTTPS
	n.allowedInternalHosts = allowedInternal
	n.targets = targets
	n.configErr = configErr
	n.secretValues = append([]string(nil), opts.SecretValues...)
	n.httpTransport = opts.HTTPTransport
	n.client = client
	n.redactor = redactor
	n.allowLoopbackForTest = opts.allowLoopbackForTest
	if n.randReader == nil {
		n.randReader = rand.Reader
	}
	n.mu.Unlock()
	return configErr
}

func (n *BarkNotifier) snapshot() (
	targets []barkTarget,
	redactor *sanitizer.Redactor,
	group, sound, encKey, encIV string,
	client *http.Client,
	publicURL string,
	publicErr, configErr error,
) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return append([]barkTarget(nil), n.targets...),
		n.redactorOrDefault(),
		n.group,
		n.sound,
		n.encryptionKey,
		n.encryptionIV,
		n.client,
		n.publicURL,
		n.publicURLError,
		n.configErr
}

func (n *BarkNotifier) redactorOrDefault() *sanitizer.Redactor {
	if n != nil && n.redactor != nil {
		return n.redactor
	}
	return sanitizer.DefaultRedactor()
}

func (n *BarkNotifier) dispatchTargets(
	ctx context.Context,
	targets []barkTarget,
	redactor *sanitizer.Redactor,
	client *http.Client,
	msg barkMessage,
	encKey, encIV string,
) error {
	if len(targets) == 0 {
		return fmt.Errorf("no Bark targets configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var errs []string
	for _, target := range targets {
		payloadBytes, err := n.encodeTargetPayload(target, msg, redactor, encKey, encIV)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", maskBarkTarget(target), SanitizeBarkErrorText(err, redactor, target.endpointURL)))
			continue
		}
		if len(payloadBytes) > maxBarkPayloadBytes {
			errs = append(errs, fmt.Sprintf("%s: bark payload exceeds limit", maskBarkTarget(target)))
			continue
		}
		if err := sendJSONPost(ctx, client, target.endpointURL, payloadBytes, redactor, "bark"); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", maskBarkTarget(target), SanitizeBarkErrorText(err, redactor, target.endpointURL)))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (n *BarkNotifier) encodeTargetPayload(
	target barkTarget,
	msg barkMessage,
	redactor *sanitizer.Redactor,
	encKey, encIV string,
) ([]byte, error) {
	if encKey != "" {
		inner := msg
		inner.DeviceKey = ""
		plaintext, err := json.Marshal(inner)
		if err != nil {
			return nil, fmt.Errorf("marshal inner bark payload: %w", err)
		}
		ivBytes := []byte(encIV)
		if len(ivBytes) == 0 {
			ivBytes, err = n.randomBarkIV()
			if err != nil {
				return nil, err
			}
		}
		ciphertext, err := encryptBarkAESCBC(plaintext, []byte(encKey), ivBytes)
		if err != nil {
			return nil, err
		}
		envelope := map[string]string{
			"ciphertext": ciphertext,
			"iv":         string(ivBytes),
		}
		if target.deviceKey != "" {
			envelope["device_key"] = target.deviceKey
		}
		return json.Marshal(envelope)
	}

	outgoing := msg
	outgoing.DeviceKey = target.deviceKey
	if redactor != nil {
		// Sanitize human text fields without invoking URL-path secret heuristics on canonical /proposals/<id> links.
		outgoing.Title = redactor.SanitizeText(outgoing.Title)
		outgoing.Body = redactor.SanitizeText(outgoing.Body)
		outgoing.Group = redactor.SanitizeText(outgoing.Group)
		outgoing.Sound = redactor.SanitizeText(outgoing.Sound)
		outgoing.URL = redactor.SanitizeText(outgoing.URL)
	}
	body, err := json.Marshal(outgoing)
	if err != nil {
		return nil, fmt.Errorf("marshal bark payload: %w", err)
	}
	return body, nil
}

func (n *BarkNotifier) randomBarkIV() ([]byte, error) {
	n.mu.RLock()
	reader := n.randReader
	n.mu.RUnlock()
	if reader == nil {
		reader = rand.Reader
	}
	raw := make([]byte, 8)
	if _, err := io.ReadFull(reader, raw); err != nil {
		return nil, fmt.Errorf("generate bark IV: %w", err)
	}
	return []byte(hex.EncodeToString(raw)), nil
}

func encryptBarkAESCBC(plaintext, key, iv []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("invalid bark encryption key")
	}
	if len(iv) != aes.BlockSize {
		return "", fmt.Errorf("bark encryption IV must be %d bytes", aes.BlockSize)
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padBytes := bytes.Repeat([]byte{byte(padding)}, padding)
	out := make([]byte, len(data)+padding)
	copy(out, data)
	copy(out[len(data):], padBytes)
	return out
}

func validateBarkEncryption(key, iv string) error {
	if key != "" {
		switch len(key) {
		case 16, 24, 32:
		default:
			return fmt.Errorf("bark encryption key must be 16, 24, or 32 bytes")
		}
	}
	if iv != "" && len(iv) != 16 {
		return fmt.Errorf("bark encryption IV must be 16 bytes")
	}
	return nil
}

func resolveBarkTargets(
	rawURL string,
	deviceKeys []string,
	allowedHTTPSHosts []string,
	allowedInternalHosts []string,
	allowLoopbackForTest bool,
) ([]barkTarget, []string, []string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		if len(deviceKeys) > 0 {
			return nil, nil, nil, fmt.Errorf("%w: bark server URL is required", ErrInvalidBarkURL)
		}
		return nil, nil, nil, nil
	}

	rawTargets := splitBarkCSV(rawURL)
	if len(rawTargets) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: bark server URL is empty", ErrInvalidBarkURL)
	}

	var resolved []barkTarget
	var collectedKeys []string
	var baseServers []string
	seenKey := make(map[string]struct{})
	addKey := func(k string) {
		if k == "" {
			return
		}
		if _, ok := seenKey[k]; !ok {
			seenKey[k] = struct{}{}
			collectedKeys = append(collectedKeys, k)
		}
	}

	for _, rawItem := range rawTargets {
		normalizedRaw := normalizeBarkScheme(rawItem)
		parsed, host, isInternal, err := parseAndValidateBarkURL(normalizedRaw, allowedHTTPSHosts, allowedInternalHosts, allowLoopbackForTest)
		if err != nil {
			return nil, nil, nil, err
		}

		cleanPath := strings.Trim(parsed.Path, "/")
		switch {
		case cleanPath == "" || strings.EqualFold(cleanPath, "push"):
			baseServers = append(baseServers, fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host))
			if len(deviceKeys) == 0 {
				// Valid base URL preconfigured before device keys are added; stay ready-awaiting-keys.
				continue
			}
			endpoint := fmt.Sprintf("%s://%s/push", parsed.Scheme, parsed.Host)
			for _, key := range dedupStrings(deviceKeys) {
				addKey(key)
				resolved = append(resolved, barkTarget{
					endpointURL: endpoint,
					deviceKey:   key,
					host:        host,
					internal:    isInternal,
				})
			}
		case !strings.Contains(cleanPath, "/"):
			// Single path segment `/<device_key>` maps to canonical POST `/push` with device_key in JSON.
			baseServers = append(baseServers, fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host))
			endpoint := fmt.Sprintf("%s://%s/push", parsed.Scheme, parsed.Host)
			keys := dedupStrings(append([]string{cleanPath}, deviceKeys...))
			for _, key := range keys {
				addKey(key)
				resolved = append(resolved, barkTarget{
					endpointURL: endpoint,
					deviceKey:   key,
					host:        host,
					internal:    isInternal,
				})
			}
		default:
			// Custom multi-segment proxy endpoint preserves path verbatim.
			baseServers = append(baseServers, fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host))
			endpoint := fmt.Sprintf("%s://%s/%s", parsed.Scheme, parsed.Host, cleanPath)
			if len(deviceKeys) == 0 {
				resolved = append(resolved, barkTarget{
					endpointURL: endpoint,
					host:        host,
					internal:    isInternal,
				})
			} else {
				for _, key := range dedupStrings(deviceKeys) {
					addKey(key)
					resolved = append(resolved, barkTarget{
						endpointURL: endpoint,
						deviceKey:   key,
						host:        host,
						internal:    isInternal,
					})
				}
			}
		}
	}

	return resolved, collectedKeys, dedupStrings(baseServers), nil
}

func parseAndValidateBarkURL(
	raw string,
	allowedHTTPSHosts []string,
	allowedInternalHosts []string,
	allowLoopbackForTest bool,
) (*url.URL, string, bool, error) {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t\x00 ") {
		return nil, "", false, ErrInvalidBarkURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Opaque != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, "", false, ErrInvalidBarkURL
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, "", false, ErrInvalidBarkURL
	}
	if port := parsed.Port(); port != "" {
		parsedPort, portErr := strconv.Atoi(port)
		if portErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, "", false, ErrInvalidBarkURL
		}
	}

	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	if host == "" {
		return nil, "", false, ErrInvalidBarkURL
	}

	if parsed.Scheme == "https" {
		if !isPublicHTTPSBarkHostAllowed(host, allowedHTTPSHosts) {
			return nil, "", false, fmt.Errorf("%w: host %q is not in allowed HTTPS Bark hosts", ErrInvalidBarkURL, host)
		}
		return parsed, host, false, nil
	}

	// HTTP is forbidden unless targeting an explicitly allowlisted internal Bark service or test loopback.
	if allowLoopbackForTest && isLocalWebhookHost(host) {
		return parsed, host, true, nil
	}
	if net.ParseIP(host) != nil || looksLikeObfuscatedIP(host) || !stringSliceContainsFold(allowedInternalHosts, host) {
		return nil, "", false, fmt.Errorf("%w: insecure HTTP host %q is not in allowed internal Bark hosts", ErrInvalidBarkURL, host)
	}
	return parsed, host, true, nil
}

func isPublicHTTPSBarkHostAllowed(host string, allowedHTTPSHosts []string) bool {
	if net.ParseIP(host) != nil || looksLikeObfuscatedIP(host) {
		return false
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, blocked := range []string{"localhost", ".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".svc", ".cluster.local", ".arpa"} {
		if host == strings.TrimPrefix(blocked, ".") || strings.HasSuffix(host, blocked) {
			return false
		}
	}
	return stringSliceContainsFold(allowedHTTPSHosts, host)
}

func looksLikeObfuscatedIP(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) == 0 {
		return true
	}
	// If every label is purely decimal, octal, or 0x-hex, treat it as an obfuscated IP literal.
	for _, label := range labels {
		if label == "" {
			return true
		}
		if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
			if _, err := strconv.ParseUint(label[2:], 16, 64); err != nil {
				return false
			}
			continue
		}
		if _, err := strconv.ParseUint(label, 10, 64); err != nil {
			return false
		}
	}
	return true
}

func validateBarkProxyURL(raw string, allowLoopbackForTest bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, "\r\n\t\x00 ") {
		return nil, ErrInvalidBarkProxyURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Opaque != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, ErrInvalidBarkProxyURL
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, ErrInvalidBarkProxyURL
	}
	if port := parsed.Port(); port != "" {
		parsedPort, portErr := strconv.Atoi(port)
		if portErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, ErrInvalidBarkProxyURL
		}
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	if host == "" || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return nil, ErrInvalidBarkProxyURL
	}
	if allowLoopbackForTest && isLocalWebhookHost(host) {
		return parsed, nil
	}
	if net.ParseIP(host) != nil || looksLikeObfuscatedIP(host) {
		return nil, ErrInvalidBarkProxyURL
	}
	isClusterSvc := !strings.Contains(host, ".") ||
		(strings.HasSuffix(host, ".svc") && len(strings.TrimSuffix(host, ".svc")) > 0) ||
		(strings.HasSuffix(host, ".svc.cluster.local") && len(strings.TrimSuffix(host, ".svc.cluster.local")) > 0)
	for _, blocked := range []string{"localhost", ".localhost", ".internal", ".localdomain", ".home.arpa", ".arpa"} {
		if host == strings.TrimPrefix(blocked, ".") || strings.HasSuffix(host, blocked) {
			return nil, ErrInvalidBarkProxyURL
		}
	}
	if (host == "local" || strings.HasSuffix(host, ".local")) && !strings.HasSuffix(host, ".svc.cluster.local") {
		return nil, ErrInvalidBarkProxyURL
	}
	if parsed.Scheme == "http" {
		// Unencrypted HTTP proxies are restricted to Kubernetes cluster service hostnames.
		if !isClusterSvc {
			return nil, fmt.Errorf("%w: insecure HTTP proxy host %q must be a cluster service DNS name", ErrInvalidBarkProxyURL, host)
		}
	}
	return parsed, nil
}

func proxyHostPort(parsedProxy *url.URL) (string, string) {
	if parsedProxy == nil {
		return "", ""
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsedProxy.Hostname()), "."))
	port := parsedProxy.Port()
	if port == "" {
		if parsedProxy.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host, port
}

func newBarkHTTPClient(allowedHTTPSHosts, allowedInternalHosts []string, allowLoopbackForTest bool, parsedProxy *url.URL, customTransport http.RoundTripper) *http.Client {
	if customTransport != nil {
		return &http.Client{
			Timeout:   10 * time.Second,
			Transport: customTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cloned := transport.Clone()
	if parsedProxy != nil {
		cloned.Proxy = http.ProxyURL(parsedProxy)
	} else {
		cloned.Proxy = nil
	}
	proxyHost, proxyPort := proxyHostPort(parsedProxy)
	dialer := net.Dialer{Timeout: 10 * time.Second}
	cloned.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("bark destination unavailable")
		}
		normalizedHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		isConfiguredProxy := proxyHost != "" && strings.EqualFold(normalizedHost, proxyHost) && port == proxyPort
		isInternal := isConfiguredProxy || (allowLoopbackForTest && isLocalWebhookHost(normalizedHost)) || stringSliceContainsFold(allowedInternalHosts, normalizedHost)
		isHTTPSHost := stringSliceContainsFold(allowedHTTPSHosts, normalizedHost)
		if !isInternal && !isHTTPSHost {
			return nil, ErrInvalidBarkURL
		}

		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, normalizedHost)
		if err != nil {
			return nil, fmt.Errorf("bark destination unavailable")
		}
		for _, candidate := range addresses {
			if !allowedBarkResolvedIP(candidate.IP, isInternal, allowLoopbackForTest) {
				continue
			}
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
		}
		return nil, fmt.Errorf("bark destination unavailable")
	}

	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: cloned,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func allowedBarkResolvedIP(ip net.IP, isInternal, allowLoopbackForTest bool) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if allowLoopbackForTest && ip.IsLoopback() {
		return true
	}
	if isInternal {
		return !ip.IsLoopback()
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !isReservedOrCGNATIP(ip)
}

func isReservedOrCGNATIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	// Block CGNAT 100.64.0.0/10, IETF 192.0.0.0/24, benchmark 198.18.0.0/15, and 0.0.0.0/8.
	switch {
	case v4[0] == 0:
		return true
	case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127:
		return true
	case v4[0] == 192 && v4[1] == 0 && v4[2] == 0:
		return true
	case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19):
		return true
	}
	return false
}

func barkProposalURL(publicURL string, redactor *sanitizer.Redactor, proposalID string) (string, error) {
	if redactor == nil {
		redactor = sanitizer.DefaultRedactor()
	}
	safeID := sanitizeDeepLinkID(redactor, proposalID)
	relPath := "/proposals/" + url.PathEscape(safeID)
	if publicURL == "" {
		return relPath, nil
	}
	safeBase := redactor.SanitizeURL(publicURL)
	parsed, err := url.Parse(safeBase)
	if err != nil || parsed == nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("public proposal URL is not allowed")
	}
	basePath := strings.TrimRight(parsed.Path, "/")
	parsed.Path = basePath + relPath
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String(), nil
}

func sanitizeDeepLinkID(redactor *sanitizer.Redactor, proposalID string) string {
	if redactor != nil {
		proposalID = redactor.SanitizeText(proposalID)
	}
	proposalID = strings.TrimSpace(proposalID)
	var b strings.Builder
	for _, r := range proposalID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-.")
	if cleaned == "" {
		return "proposal"
	}
	if len(cleaned) > 128 {
		return cleaned[:128]
	}
	return cleaned
}

func diagnosisHasProposedSolution(d *triage.Diagnosis) bool {
	if d == nil {
		return false
	}
	if strings.TrimSpace(d.RemediationPlan) != "" || strings.TrimSpace(d.ProposedCommand) != "" || strings.TrimSpace(d.GitOpsPatch) != "" {
		return true
	}
	for _, cmd := range d.ProposedCommands {
		if strings.TrimSpace(cmd) != "" {
			return true
		}
	}
	return false
}

func diagnosisCompletedAIInvestigation(d *triage.Diagnosis) bool {
	if d == nil {
		return false
	}
	if strings.TrimSpace(d.AgentHarness) != "" || strings.TrimSpace(d.GitOpsPatch) != "" {
		return true
	}
	provider := strings.TrimSpace(d.ProviderName)
	if provider == "" {
		return false
	}
	if strings.EqualFold(provider, triage.RuleBasedProviderName) ||
		strings.EqualFold(provider, "rule-based") ||
		strings.EqualFold(provider, triage.NoOpProviderName) ||
		strings.EqualFold(provider, "noop") {
		return false
	}
	return true
}

type sanitizedBarkProposal struct {
	ID                 string
	Namespace          string
	Kind               string
	Name               string
	Diagnosis          *triage.SanitizedDiagnosis
	Status             remediation.ProposalStatus
	ExecutionResult    string
	ExecutionError     string
	PRURL              string
	PRNumber           int
	PRBranch           string
	PRRepo             string
	PRDraft            bool
	VerificationStatus string
	VerificationError  string
}

func sanitizeBarkProposal(redactor *sanitizer.Redactor, p *remediation.Proposal) *sanitizedBarkProposal {
	if redactor == nil {
		redactor = sanitizer.DefaultRedactor()
	}
	out := &sanitizedBarkProposal{
		ID:                 redactor.SanitizeStructuredText(p.ID),
		Namespace:          redactor.SanitizeStructuredText(p.Namespace),
		Kind:               redactor.SanitizeStructuredText(p.Kind),
		Name:               redactor.SanitizeStructuredText(p.Name),
		Status:             p.Status,
		ExecutionResult:    redactor.SanitizeStructuredText(p.ExecutionResult),
		ExecutionError:     redactor.SanitizeStructuredText(p.ExecutionError),
		PRURL:              redactor.SanitizeURL(p.PRURL),
		PRNumber:           p.PRNumber,
		PRBranch:           redactor.SanitizeStructuredText(p.PRBranch),
		PRRepo:             redactor.SanitizeStructuredText(p.PRRepo),
		PRDraft:            p.PRDraft,
		VerificationStatus: redactor.SanitizeStructuredText(string(p.VerificationStatus)),
		VerificationError:  redactor.SanitizeStructuredText(p.VerificationError),
	}
	if p.Diagnosis != nil {
		out.Diagnosis = p.Diagnosis.SanitizedWithRedactor(redactor)
	}
	return out
}

func buildBarkProposalBody(p *sanitizedBarkProposal) string {
	d := p.Diagnosis
	var lines []string
	lines = append(lines, fmt.Sprintf("Target: %s/%s/%s (%s)", fallbackString(p.Namespace, "cluster"), p.Kind, p.Name, d.ActionType))
	if summary := strings.TrimSpace(d.Summary); summary != "" {
		lines = append(lines, "Summary: "+summary)
	}
	if root := strings.TrimSpace(d.RootCause); root != "" {
		lines = append(lines, "Root Cause: "+root)
	}
	switch {
	case strings.TrimSpace(d.RemediationPlan) != "":
		lines = append(lines, "Solution: "+strings.TrimSpace(d.RemediationPlan))
	case strings.TrimSpace(d.ProposedCommand) != "":
		lines = append(lines, "Solution: "+strings.TrimSpace(d.ProposedCommand))
	case len(d.ProposedCommands) > 0:
		lines = append(lines, "Solution: "+strings.Join(d.ProposedCommands, "; "))
	case strings.TrimSpace(d.GitOpsPatch) != "":
		lines = append(lines, "Solution: GitOps patch prepared")
	}
	lines = append(lines, "Action: Tap to Approve, Suggest different action, or Ignore.")
	return truncateRunes(strings.Join(lines, "\n"), maxBarkBodyRunes)
}

// ExtractBarkURLSecrets returns credential-bearing components (userinfo and embedded device keys)
// from Bark URL(s) so non-secret base server URLs (e.g. https://bark.kubeb.com) remain visible.
func ExtractBarkURLSecrets(rawURL string) []string {
	var secrets []string
	for _, rawItem := range splitBarkCSV(rawURL) {
		parsed, err := url.Parse(normalizeBarkScheme(rawItem))
		if err != nil || parsed == nil {
			continue
		}
		if parsed.User != nil {
			if userInfo := parsed.User.String(); userInfo != "" {
				secrets = append(secrets, userInfo)
			}
			if pw, ok := parsed.User.Password(); ok && len(pw) >= 4 {
				secrets = append(secrets, pw)
			}
		}
		seg := strings.Trim(parsed.Path, "/")
		if seg != "" && !strings.EqualFold(seg, "push") && len(seg) >= 4 {
			secrets = append(secrets, seg)
			for _, part := range strings.Split(seg, "/") {
				part = strings.TrimSpace(part)
				lower := strings.ToLower(part)
				if len(part) >= 4 && lower != "push" && lower != "api" && lower != "v1" && lower != "v2" {
					secrets = append(secrets, part)
				}
			}
		}
		for _, vals := range parsed.Query() {
			for _, v := range vals {
				if trimmed := strings.TrimSpace(v); len(trimmed) >= 4 {
					secrets = append(secrets, trimmed)
				}
			}
		}
	}
	return dedupStrings(secrets)
}

func buildBarkRedactor(baseSecrets []string, rawURL string, keys []string, encKey, encIV string) *sanitizer.Redactor {
	secrets := make([]string, 0, len(baseSecrets)+len(keys)+4)
	for _, s := range baseSecrets {
		if len(strings.TrimSpace(s)) >= 4 {
			secrets = append(secrets, s)
		}
	}
	for _, k := range keys {
		if len(strings.TrimSpace(k)) >= 4 {
			secrets = append(secrets, k)
		}
	}
	if len(encKey) >= 4 {
		secrets = append(secrets, encKey)
	}
	if len(encIV) >= 4 {
		secrets = append(secrets, encIV)
	}
	secrets = append(secrets, ExtractBarkURLSecrets(rawURL)...)
	return sanitizer.RedactorForSecrets(secrets...)
}

func normalizeBarkScheme(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "barks://"):
		return "https://" + trimmed[len("barks://"):]
	case strings.HasPrefix(lower, "bark://"):
		return "http://" + trimmed[len("bark://"):]
	default:
		return trimmed
	}
}

func maskBarkEndpointURL(rawURL string) string {
	parsed, err := url.Parse(normalizeBarkScheme(strings.TrimSpace(rawURL)))
	if err != nil || parsed == nil || parsed.Hostname() == "" {
		return "[REDACTED-BARK-URL]"
	}
	cleanPath := strings.Trim(parsed.Path, "/")
	switch {
	case cleanPath == "":
		return fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
	case strings.EqualFold(cleanPath, "push"):
		return fmt.Sprintf("%s://%s/push", parsed.Scheme, parsed.Host)
	default:
		return fmt.Sprintf("%s://%s/•••", parsed.Scheme, parsed.Host)
	}
}

func maskBarkTarget(target barkTarget) string {
	base := maskBarkEndpointURL(target.endpointURL)
	if base == "[REDACTED-BARK-URL]" {
		return base
	}
	if target.deviceKey == "" {
		return base
	}
	return fmt.Sprintf("%s (%s)", base, maskBarkSecret(target.deviceKey))
}

func maskBarkSecret(secret string) string {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ""
	}
	if len(secret) <= 8 {
		return "•••"
	}
	visible := len(secret) / 4
	if visible > 4 {
		visible = 4
	}
	if visible < 1 {
		return "•••"
	}
	return "•••" + secret[len(secret)-visible:]
}

func splitBarkCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func normalizeNonEmptyList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func normalizeHostAllowlist(items []string, useDefaults bool, defaults []string) []string {
	src := items
	if useDefaults {
		src = defaults
	}
	out := make([]string, 0, len(src))
	seen := make(map[string]struct{}, len(src))
	for _, item := range src {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), "."))
		if host == "" {
			continue
		}
		if _, ok := seen[host]; !ok {
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	return out
}

func dedupStrings(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func stringSliceContainsFold(haystack []string, needle string) bool {
	for _, candidate := range haystack {
		if strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(needle)) {
			return true
		}
	}
	return false
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func fallbackString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
