package legacyserver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kubebee-com/sre/pkg/identity"
	"golang.org/x/oauth2"
)

func TestOIDCAuthenticatorSessionLifecycle(t *testing.T) {
	auth := &oidcAuthenticator{
		issuer:     "https://sso.example.com/realms/infra",
		clientID:   "sre",
		publicURL:  "https://sre.infra.kubeb.com",
		challenges: make(map[string]loginChallenge),
		sessions:   make(map[string]browserSession),
	}

	sessionID := identity.NewID()
	principal := identity.Principal{
		ID:                identity.NewID(),
		Issuer:            auth.issuer,
		Email:             "sre-admin@kubeb.com",
		PreferredUsername: "sre-admin",
		Name:              "SRE Administrator",
		IssuedAt:          time.Now(),
		ExpiresAt:         time.Now().Add(10 * time.Minute),
	}

	auth.sessions[sessionID] = browserSession{
		principal: principal,
		expires:   principal.ExpiresAt,
	}

	req := httptest.NewRequest(http.MethodGet, "https://sre.infra.kubeb.com/api/status", nil)
	req.AddCookie(&http.Cookie{
		Name:  "sre-session",
		Value: sessionID,
	})

	gotPrincipal, ok := auth.authenticateSession(req)
	if !ok {
		t.Fatalf("expected authenticateSession to succeed")
	}
	if gotPrincipal.Email != "sre-admin@kubeb.com" {
		t.Errorf("got email %q, expected sre-admin@kubeb.com", gotPrincipal.Email)
	}

	// Test session older than MaxIdentityAge remains valid until session.expires.
	longSessionID := identity.NewID()
	auth.sessions[longSessionID] = browserSession{
		principal: identity.Principal{
			ID:        identity.NewID(),
			Issuer:    auth.issuer,
			Email:     "sre-admin@kubeb.com",
			IssuedAt:  time.Now().Add(-2 * time.Hour),
			ExpiresAt: time.Now().Add(2 * time.Hour),
		},
		expires: time.Now().Add(2 * time.Hour),
	}
	longReq := httptest.NewRequest(http.MethodGet, "https://sre.infra.kubeb.com/api/status", nil)
	longReq.AddCookie(&http.Cookie{Name: "sre-session", Value: longSessionID})
	if _, ok := auth.authenticateSession(longReq); !ok {
		t.Fatalf("expected verified interactive browser session older than MaxIdentityAge to stay valid before session.expires")
	}

	// Test logout clears session
	w := httptest.NewRecorder()
	auth.handleLogout(w, req)
	if _, ok := auth.sessions[sessionID]; ok {
		t.Errorf("expected session %s to be deleted after logout", sessionID)
	}

	cookies := w.Result().Cookies()
	var clearedCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "sre-session" {
			clearedCookie = c
			break
		}
	}
	if clearedCookie == nil || clearedCookie.MaxAge >= 0 {
		t.Errorf("expected sre-session cookie to be cleared (MaxAge < 0)")
	}
}

func TestServerOIDCAuthenticateRequest(t *testing.T) {
	auth := &oidcAuthenticator{
		issuer:     "https://sso.example.com/realms/infra",
		clientID:   "sre",
		publicURL:  "https://sre.infra.kubeb.com",
		challenges: make(map[string]loginChallenge),
		sessions:   make(map[string]browserSession),
	}

	srv := &Server{
		authenticator: newTokenAuthenticator("static-secret-token"),
		oidcAuth:      auth,
	}

	// 1. Session Cookie Auth
	sessionID := identity.NewID()
	auth.sessions[sessionID] = browserSession{
		principal: identity.Principal{
			ID:        identity.NewID(),
			Issuer:    auth.issuer,
			Email:     "alice@kubeb.com",
			IssuedAt:  time.Now(),
			ExpiresAt: time.Now().Add(10 * time.Minute),
		},
		expires: time.Now().Add(10 * time.Minute),
	}

	sessionReq := httptest.NewRequest(http.MethodGet, "/api/issues", nil)
	sessionReq.AddCookie(&http.Cookie{Name: "sre-session", Value: sessionID})
	actor, ok := srv.authenticateRequest(sessionReq)
	if !ok || actor != "alice@kubeb.com" {
		t.Fatalf("expected session auth as alice@kubeb.com, got %s (ok=%v)", actor, ok)
	}

	// 2. Static Bearer Token Auth (break-glass fallback)
	tokenReq := httptest.NewRequest(http.MethodGet, "/api/issues", nil)
	tokenReq.Header.Set("Authorization", "Bearer static-secret-token")
	actor, ok = srv.authenticateRequest(tokenReq)
	if !ok || actor != "api-token" {
		t.Fatalf("expected static token auth as api-token, got %s (ok=%v)", actor, ok)
	}

	// 3. Unauthenticated request
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/issues", nil)
	actor, ok = srv.authenticateRequest(unauthReq)
	if ok {
		t.Fatalf("expected unauthenticated request to fail, got actor=%s", actor)
	}
}

func TestServerAuthConfigAndMe(t *testing.T) {
	auth := &oidcAuthenticator{
		issuer:     "https://sso.example.com/realms/infra",
		clientID:   "sre",
		publicURL:  "https://sre.infra.kubeb.com",
		challenges: make(map[string]loginChallenge),
		sessions:   make(map[string]browserSession),
	}

	srv := &Server{
		authenticator:   newTokenAuthenticator("secret"),
		oidcAuth:        auth,
		requireAPIToken: true,
	}

	// Test /api/auth/config
	cfgReq := httptest.NewRequest(http.MethodGet, "/api/auth/config", nil)
	cfgRec := httptest.NewRecorder()
	srv.handleAuthConfig(cfgRec, cfgReq)

	if cfgRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/auth/config, got %d", cfgRec.Code)
	}
	var configResp map[string]interface{}
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &configResp); err != nil {
		t.Fatalf("failed to parse /api/auth/config JSON: %v", err)
	}
	if configResp["oidc_enabled"] != true {
		t.Errorf("expected oidc_enabled=true")
	}

	// Test /api/auth/me unauthenticated
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meRec := httptest.NewRecorder()
	srv.handleAuthMe(meRec, meReq)

	var meResp map[string]interface{}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("failed to parse /api/auth/me JSON: %v", err)
	}
	if meResp["authenticated"] != false {
		t.Errorf("expected authenticated=false for anonymous caller")
	}

	// Test /api/auth/me authenticated with session
	sessionID := identity.NewID()
	auth.sessions[sessionID] = browserSession{
		principal: identity.Principal{
			ID:                identity.NewID(),
			Issuer:            auth.issuer,
			Email:             "bob@kubeb.com",
			PreferredUsername: "bob",
			Name:              "Bob Builder",
			IssuedAt:          time.Now(),
			ExpiresAt:         time.Now().Add(10 * time.Minute),
		},
		expires: time.Now().Add(10 * time.Minute),
	}
	meAuthReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meAuthReq.AddCookie(&http.Cookie{Name: "sre-session", Value: sessionID})
	meAuthRec := httptest.NewRecorder()
	srv.handleAuthMe(meAuthRec, meAuthReq)

	var meAuthResp map[string]interface{}
	if err := json.Unmarshal(meAuthRec.Body.Bytes(), &meAuthResp); err != nil {
		t.Fatalf("failed to parse authenticated /api/auth/me JSON: %v", err)
	}
	if meAuthResp["authenticated"] != true || meAuthResp["email"] != "bob@kubeb.com" || meAuthResp["auth_type"] != "oidc" {
		t.Errorf("unexpected /api/auth/me response: %+v", meAuthResp)
	}
}

func TestOIDCCallbackURLResolution(t *testing.T) {
	tests := []struct {
		name      string
		publicURL string
		reqHost   string
		reqHeader map[string]string
		want      string
	}{
		{
			name:      "Explicit publicURL configured",
			publicURL: "https://sre.infra.kubeb.com",
			reqHost:   "internal.host:8080",
			want:      "https://sre.infra.kubeb.com/auth/callback",
		},
		{
			name:      "Unexpanded template variable falls back to host header",
			publicURL: "https://${cluster__apps__sre__domain:=sre.infra.kubeb.com}",
			reqHost:   "sre.infra.kubeb.com",
			reqHeader: map[string]string{"X-Forwarded-Proto": "https"},
			want:      "https://sre.infra.kubeb.com/auth/callback",
		},
		{
			name:      "Empty publicURL uses forwarded host and proto",
			publicURL: "",
			reqHost:   "10.42.0.200:8080",
			reqHeader: map[string]string{
				"X-Forwarded-Proto": "https",
				"X-Forwarded-Host":  "sre.infra.kubeb.com",
			},
			want: "https://sre.infra.kubeb.com/auth/callback",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := &oidcAuthenticator{publicURL: tt.publicURL}
			req := httptest.NewRequest(http.MethodGet, "http://"+tt.reqHost+"/auth/login", nil)
			req.Host = tt.reqHost
			for k, v := range tt.reqHeader {
				req.Header.Set(k, v)
			}
			got := auth.callbackURL(req)
			if got != tt.want {
				t.Errorf("callbackURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOIDCErrorsDoNotLeakRawUpstreamDetails(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	unavailableAuth := &oidcAuthenticator{
		issuer:     deadURL,
		clientID:   "sre",
		challenges: make(map[string]loginChallenge),
		sessions:   make(map[string]browserSession),
	}
	loginRec := httptest.NewRecorder()
	unavailableAuth.handleLogin(loginRec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if loginRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("handleLogin() status = %d, want 503", loginRec.Code)
	}
	if strings.TrimSpace(loginRec.Body.String()) != "SSO identity provider unavailable" || strings.Contains(loginRec.Body.String(), deadURL) {
		t.Fatalf("handleLogin() leaked internal error details: %q", loginRec.Body.String())
	}

	const upstreamSecret = "upstream-oauth-secret-detail-9999"
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"` + upstreamSecret + `"}`))
	}))
	defer tokenServer.Close()

	exchangeAuth := &oidcAuthenticator{
		verifier: &identity.OIDCVerifier{},
		oauthCfg: &oauth2.Config{
			ClientID: "sre",
			Endpoint: oauth2.Endpoint{AuthURL: tokenServer.URL + "/auth", TokenURL: tokenServer.URL + "/token"},
		},
		challenges: map[string]loginChallenge{
			"state-1": {verifier: "ver", nonce: "nonce-1", expires: time.Now().Add(time.Minute)},
		},
		sessions: make(map[string]browserSession),
	}
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?state=state-1&code=bad-code", nil)
	cbReq.AddCookie(&http.Cookie{Name: "sre-login-state", Value: "state-1"})
	cbRec := httptest.NewRecorder()
	exchangeAuth.handleCallback(cbRec, cbReq)
	if cbRec.Code != http.StatusUnauthorized {
		t.Fatalf("handleCallback() exchange failure status = %d, want 401", cbRec.Code)
	}
	if strings.TrimSpace(cbRec.Body.String()) != "token exchange failed" || strings.Contains(cbRec.Body.String(), upstreamSecret) {
		t.Fatalf("handleCallback() leaked exchange details: %q", cbRec.Body.String())
	}

	idTokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","id_token":"malformed-id-token-canary"}`))
	}))
	defer idTokenServer.Close()

	verifyAuth := &oidcAuthenticator{
		verifier: &identity.OIDCVerifier{},
		oauthCfg: &oauth2.Config{
			ClientID: "sre",
			Endpoint: oauth2.Endpoint{AuthURL: idTokenServer.URL + "/auth", TokenURL: idTokenServer.URL + "/token"},
		},
		challenges: map[string]loginChallenge{
			"state-2": {verifier: "ver", nonce: "nonce-2", expires: time.Now().Add(time.Minute)},
		},
		sessions: make(map[string]browserSession),
	}
	vReq := httptest.NewRequest(http.MethodGet, "/auth/callback?state=state-2&code=ok-code", nil)
	vReq.AddCookie(&http.Cookie{Name: "sre-login-state", Value: "state-2"})
	vRec := httptest.NewRecorder()
	verifyAuth.handleCallback(vRec, vReq)
	if vRec.Code != http.StatusUnauthorized {
		t.Fatalf("handleCallback() verification failure status = %d, want 401", vRec.Code)
	}
	if strings.TrimSpace(vRec.Body.String()) != "identity verification failed" {
		t.Fatalf("handleCallback() leaked verification details: %q", vRec.Body.String())
	}
}

func TestServerOIDCProxyAccessTokenAuthentication(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	oidcServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                issuer,
				"jwks_uri":                              issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{map[string]any{
					"kty": "RSA",
					"alg": "RS256",
					"kid": "proxy-test",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer oidcServer.Close()
	issuer = oidcServer.URL

	proxyVerifier, err := identity.NewOIDCVerifierWithClient(context.Background(), issuer, "oauth2-proxy", oidcServer.Client())
	if err != nil {
		t.Fatalf("NewOIDCVerifierWithClient error = %v", err)
	}
	primaryVerifier, err := identity.NewOIDCVerifierWithClient(context.Background(), issuer, "sre", oidcServer.Client())
	if err != nil {
		t.Fatalf("NewOIDCVerifierWithClient(sre) error = %v", err)
	}

	auth := &oidcAuthenticator{
		issuer:         issuer,
		clientID:       "sre",
		publicURL:      "https://sre.kubeb.com",
		proxyClientIDs: []string{"oauth2-proxy"},
		verifier:       primaryVerifier,
		proxyVerifiers: []*identity.OIDCVerifier{proxyVerifier},
		oauthCfg:       &oauth2.Config{ClientID: "sre"},
		challenges:     make(map[string]loginChallenge),
		sessions:       make(map[string]browserSession),
	}
	srv := &Server{
		authenticator:      newTokenAuthenticator("static-secret-token"),
		oidcAuth:           auth,
		oidcAutoLogin:      true,
		requireAPIToken:    true,
		limiter:            newClientLimiter(600, 20),
		authFailureLimiter: newClientLimiter(600, 20),
	}

	signToken := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "proxy-test"
		signed, signErr := tok.SignedString(key)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return signed
	}

	// Token older than 15m MaxIdentityAge, but still valid within Keycloak accessTokenLifespan (100m).
	validProxyToken := signToken(jwt.MapClaims{
		"iss":                issuer,
		"aud":                []string{"oauth2-proxy", "account"},
		"azp":                "oauth2-proxy",
		"sub":                "user-123",
		"email":              "kevixw@gmail.com",
		"preferred_username": "kevixw@gmail.com",
		"name":               "Kevin Wang",
		"iat":                time.Now().Add(-30 * time.Minute).Unix(),
		"exp":                time.Now().Add(70 * time.Minute).Unix(),
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Auth-Request-Access-Token", validProxyToken)
	handler, err := srv.newHandler()
	if err != nil {
		t.Fatalf("srv.Handler error = %v", err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Kubebee SRE") || strings.Contains(rec.Body.String(), "loadProtectedDashboard") || strings.Contains(rec.Body.String(), "bootstrap-token") {
		t.Fatalf("expected direct dashboard render without bootstrap SSO prompt, got status=%d body_len=%d", rec.Code, rec.Body.Len())
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.Header.Set("X-Auth-Request-Access-Token", validProxyToken)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	var meResp map[string]any
	if err := json.Unmarshal(meRec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode /api/auth/me: %v", err)
	}
	if meResp["authenticated"] != true || meResp["email"] != "kevixw@gmail.com" || meResp["auth_type"] != "oidc" {
		t.Fatalf("unexpected /api/auth/me response: %+v", meResp)
	}

	cfgReq := httptest.NewRequest(http.MethodGet, "/api/auth/config", nil)
	cfgRec := httptest.NewRecorder()
	handler.ServeHTTP(cfgRec, cfgReq)
	var cfgResp map[string]any
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode /api/auth/config: %v", err)
	}
	if cfgResp["auto_login"] != true {
		t.Fatalf("expected auto_login=true in /api/auth/config, got %+v", cfgResp)
	}

	// Wrong audience/azp or unsigned email-only header must be rejected.
	wrongAudToken := signToken(jwt.MapClaims{
		"iss":   issuer,
		"aud":   "other-client",
		"sub":   "user-123",
		"email": "kevixw@gmail.com",
		"iat":   time.Now().Add(-time.Minute).Unix(),
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	badReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	badReq.Header.Set("X-Auth-Request-Email", "kevixw@gmail.com")
	badReq.Header.Set("X-Auth-Request-Access-Token", wrongAudToken)
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for untrusted audience proxy token, got %d", badRec.Code)
	}

	spoofReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	spoofReq.Header.Set("X-Auth-Request-Email", "kevixw@gmail.com")
	spoofRec := httptest.NewRecorder()
	handler.ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when X-Auth-Request-Email is sent without signed JWT, got %d", spoofRec.Code)
	}

	// Authorization: Bearer <proxy-jwt> must also authenticate via proxyVerifiers
	// (matching ingress auth-response-headers forwarding Authorization alongside X-Auth-Request-*).
	bearerProxyReq := httptest.NewRequest(http.MethodGet, "/", nil)
	bearerProxyReq.Header.Set("Authorization", "Bearer "+validProxyToken)
	bearerProxyRec := httptest.NewRecorder()
	handler.ServeHTTP(bearerProxyRec, bearerProxyReq)
	if bearerProxyRec.Code != http.StatusOK || strings.Contains(bearerProxyRec.Body.String(), "loadProtectedDashboard") {
		t.Fatalf("expected Authorization: Bearer proxy JWT to serve dashboard directly, got status=%d", bearerProxyRec.Code)
	}

	bearerStatusReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	bearerStatusReq.Header.Set("Authorization", "Bearer "+validProxyToken)
	bearerStatusRec := httptest.NewRecorder()
	handler.ServeHTTP(bearerStatusRec, bearerStatusReq)
	if bearerStatusRec.Code != http.StatusOK {
		t.Fatalf("expected /api/status with Authorization: Bearer proxy JWT to return 200, got %d", bearerStatusRec.Code)
	}
}

func TestOIDCCallbackCompletesLoginExtendsShortIDTokenTTLAndServesDashboard(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	var expectedNonce string
	oidcServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                issuer,
				"authorization_endpoint":                issuer + "/auth",
				"token_endpoint":                        issuer + "/token",
				"jwks_uri":                              issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{map[string]any{
					"kty": "RSA",
					"alg": "RS256",
					"kid": "cb-test",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				}},
			})
		case "/token":
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss":                issuer,
				"aud":                "sre",
				"azp":                "sre",
				"sub":                "operator-1",
				"email":              "operator@example.test",
				"preferred_username": "operator",
				"name":               "Cluster Operator",
				"nonce":              expectedNonce,
				"iat":                time.Now().Unix(),
				"exp":                time.Now().Add(5 * time.Minute).Unix(),
			})
			tok.Header["kid"] = "cb-test"
			idToken, signErr := tok.SignedString(key)
			if signErr != nil {
				t.Fatal(signErr)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "access-ok",
				"token_type":   "Bearer",
				"id_token":     idToken,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer oidcServer.Close()
	issuer = oidcServer.URL

	verifier, err := identity.NewOIDCVerifierWithClient(context.Background(), issuer, "sre", oidcServer.Client())
	if err != nil {
		t.Fatalf("NewOIDCVerifierWithClient error = %v", err)
	}

	auth := &oidcAuthenticator{
		issuer:     issuer,
		clientID:   "sre",
		publicURL:  "https://sre.example.test",
		verifier:   verifier,
		oauthCfg:   &oauth2.Config{ClientID: "sre", Endpoint: verifier.OAuthEndpoint(), Scopes: []string{"openid", "email", "profile"}},
		challenges: make(map[string]loginChallenge),
		sessions:   make(map[string]browserSession),
	}
	srv := &Server{
		authenticator:      newTokenAuthenticator("static-secret-token"),
		oidcAuth:           auth,
		oidcAutoLogin:      true,
		publicURL:          "https://sre.example.test",
		limiter:            newClientLimiter(600, 20),
		authFailureLimiter: newClientLimiter(600, 20),
	}
	h, err := srv.newHandler()
	if err != nil {
		t.Fatalf("newHandler error = %v", err)
	}

	loginReq := httptest.NewRequest(http.MethodGet, "https://sre.example.test/auth/login", nil)
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther {
		t.Fatalf("GET /auth/login status = %d, want 303", loginRec.Code)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse login redirect: %v", err)
	}
	state := loc.Query().Get("state")
	expectedNonce = loc.Query().Get("nonce")
	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "sre-login-state" {
			stateCookie = c
		}
	}
	if state == "" || expectedNonce == "" || stateCookie == nil {
		t.Fatalf("missing state/nonce/cookie from /auth/login")
	}

	cbReq := httptest.NewRequest(http.MethodGet, "https://sre.example.test/auth/callback?state="+url.QueryEscape(state)+"&code=auth-code-1", nil)
	cbReq.AddCookie(stateCookie)
	cbReq = cbReq.WithContext(context.WithValue(cbReq.Context(), oauth2.HTTPClient, oidcServer.Client()))
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("GET /auth/callback status = %d, want 303 (%s)", cbRec.Code, cbRec.Body.String())
	}

	var sessionCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == "sre-session" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatalf("expected sre-session cookie after /auth/callback")
	}
	if sessionCookie.MaxAge < int((11 * time.Hour).Seconds()) {
		t.Fatalf("expected interactive browser session TTL >= 11h even with 5m ID token, got MaxAge=%d", sessionCookie.MaxAge)
	}

	dashReq := httptest.NewRequest(http.MethodGet, "https://sre.example.test/", nil)
	dashReq.AddCookie(sessionCookie)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK || strings.Contains(dashRec.Body.String(), "loadProtectedDashboard") {
		t.Fatalf("expected authenticated dashboard HTML without bootstrap login prompt, got status=%d", dashRec.Code)
	}

	meReq := httptest.NewRequest(http.MethodGet, "https://sre.example.test/api/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	var me map[string]any
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil {
		t.Fatalf("decode /api/auth/me: %v", err)
	}
	if me["authenticated"] != true || me["email"] != "operator@example.test" {
		t.Fatalf("expected authenticated operator in /api/auth/me, got %+v", me)
	}
}
