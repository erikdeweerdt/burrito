package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gorilla/sessions"
	"github.com/labstack/echo-contrib/v5/session"
	"github.com/labstack/echo/v5"
	"github.com/padok-team/burrito/internal/burrito/config"
	"golang.org/x/oauth2"
)

type capturedTokenRequest struct {
	AuthHeader string
	Form       url.Values
}

type mockOIDCProvider struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  []capturedTokenRequest
}

func newMockOIDCProvider(t *testing.T, clientID string) *mockOIDCProvider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	pubJWK := jose.JSONWebKey{
		Key:       &key.PublicKey,
		KeyID:     "test-key",
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", pubJWK.KeyID),
	)
	if err != nil {
		t.Fatalf("failed to create JWS signer: %v", err)
	}

	m := &mockOIDCProvider{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                                m.server.URL,
			"authorization_endpoint":                m.server.URL + "/authorize",
			"token_endpoint":                        m.server.URL + "/token",
			"jwks_uri":                              m.server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		}); err != nil {
			t.Errorf("failed to write discovery response: %v", err)
		}
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}}); err != nil {
			t.Errorf("failed to write jwks response: %v", err)
		}
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.calls = append(m.calls, capturedTokenRequest{
			AuthHeader: r.Header.Get("Authorization"),
			Form:       r.PostForm,
		})
		m.mu.Unlock()

		now := time.Now()
		payload, err := json.Marshal(map[string]interface{}{
			"iss":   m.server.URL,
			"sub":   "user-123",
			"aud":   clientID,
			"exp":   now.Add(time.Hour).Unix(),
			"iat":   now.Unix(),
			"email": "user@example.com",
			"name":  "Test User",
		})
		if err != nil {
			http.Error(w, "marshal error", http.StatusInternalServerError)
			return
		}
		jwsObj, err := signer.Sign(payload)
		if err != nil {
			http.Error(w, "sign error", http.StatusInternalServerError)
			return
		}
		idToken, err := jwsObj.CompactSerialize()
		if err != nil {
			http.Error(w, "serialize error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token": "test-access-token",
			"token_type":   "Bearer",
			"id_token":     idToken,
		}); err != nil {
			t.Errorf("failed to write token response: %v", err)
		}
	})

	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockOIDCProvider) tokenCalls() []capturedTokenRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]capturedTokenRequest, len(m.calls))
	copy(out, m.calls)
	return out
}

func newTestServer(t *testing.T, h *OAuthAuthHandlers, store sessions.Store) *echo.Echo {
	t.Helper()
	e := echo.New()
	e.Use(session.Middleware(store))
	e.GET("/auth/login", h.HandleLogin)
	e.GET("/auth/callback", h.HandleCallback)
	return e
}

func TestOAuthPKCE_PublicClient(t *testing.T) {
	const clientID = "burrito-public"
	const cookieName = "burrito_session"

	mock := newMockOIDCProvider(t, clientID)
	cfg := &config.Config{
		Server: config.ServerConfig{
			OIDC: config.OIDCConfig{
				Enabled:     true,
				IssuerURL:   mock.server.URL,
				ClientID:    clientID,
				RedirectURL: "https://burrito.example.com/auth/callback",
				Scopes:      []string{"openid", "profile", "email"},
			},
		},
	}

	h, err := New(cfg, context.Background(), nil, cookieName)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if h.OAuth2Config.Endpoint.AuthStyle != oauth2.AuthStyleInParams {
		t.Fatalf("AuthStyle = %v, want AuthStyleInParams for public client", h.OAuth2Config.Endpoint.AuthStyle)
	}

	store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	e := newTestServer(t, h, store)

	// Step 1: login redirects with PKCE S256 challenge and stores verifier in session.
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	loginRec := httptest.NewRecorder()
	e.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("login status = %d, want %d", loginRec.Code, http.StatusTemporaryRedirect)
	}
	redirectURL, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid redirect URL: %v", err)
	}
	q := redirectURL.Query()
	state := q.Get("state")
	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")
	if state == "" {
		t.Fatal("login redirect missing state")
	}
	if method != "S256" {
		t.Fatalf("code_challenge_method = %q, want %q", method, "S256")
	}
	if challenge == "" {
		t.Fatal("login redirect missing code_challenge")
	}

	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login response missing session cookie")
	}

	// Step 2: callback exchanges code with verifier and client_id in form body, no Basic auth.
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(state)+"&code=auth-code-123", nil)
	for _, ck := range cookies {
		cbReq.AddCookie(ck)
	}
	cbRec := httptest.NewRecorder()
	e.ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("callback status = %d, want %d (body: %s)", cbRec.Code, http.StatusTemporaryRedirect, cbRec.Body.String())
	}
	if loc := cbRec.Header().Get("Location"); loc != "/layers" {
		t.Fatalf("callback redirect = %q, want %q", loc, "/layers")
	}

	calls := mock.tokenCalls()
	if len(calls) != 1 {
		t.Fatalf("token endpoint calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.AuthHeader != "" {
		t.Errorf("unexpected Authorization header for public client: %q", call.AuthHeader)
	}
	if got := call.Form.Get("client_id"); got != clientID {
		t.Errorf("token form client_id = %q, want %q", got, clientID)
	}
	if got := call.Form.Get("client_secret"); got != "" {
		t.Errorf("unexpected client_secret in token form for public client: %q", got)
	}
	verifier := call.Form.Get("code_verifier")
	if verifier == "" {
		t.Fatal("token request missing code_verifier")
	}
	if got := oauth2.S256ChallengeFromVerifier(verifier); got != challenge {
		t.Errorf("S256(code_verifier) = %q, want code_challenge %q", got, challenge)
	}

	// Verify session cleaned up state and PKCE verifier and stored user info.
	postReq := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, ck := range cbRec.Result().Cookies() {
		postReq.AddCookie(ck)
	}
	sess, err := store.Get(postReq, cookieName)
	if err != nil {
		t.Fatalf("failed to decode post-callback session: %v", err)
	}
	if got := sess.Values["user_id"]; got != "user-123" {
		t.Errorf("session user_id = %v, want %q", got, "user-123")
	}
	if _, exists := sess.Values["oauth_state"]; exists {
		t.Error("oauth_state was not deleted from session")
	}
	if _, exists := sess.Values["oauth_pkce_verifier"]; exists {
		t.Error("oauth_pkce_verifier was not deleted from session")
	}
}

func TestOAuthPKCE_ConfidentialClient(t *testing.T) {
	const clientID = "burrito-confidential"
	const clientSecret = "top-secret"
	const cookieName = "burrito_session"

	mock := newMockOIDCProvider(t, clientID)
	cfg := &config.Config{
		Server: config.ServerConfig{
			OIDC: config.OIDCConfig{
				Enabled:      true,
				IssuerURL:    mock.server.URL,
				ClientID:     clientID,
				ClientSecret: clientSecret,
				RedirectURL:  "https://burrito.example.com/auth/callback",
				Scopes:       []string{"openid", "profile", "email"},
			},
		},
	}

	h, err := New(cfg, context.Background(), nil, cookieName)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if h.OAuth2Config.Endpoint.AuthStyle != oauth2.AuthStyleAutoDetect {
		t.Fatalf("AuthStyle = %v, want AuthStyleAutoDetect for confidential client", h.OAuth2Config.Endpoint.AuthStyle)
	}

	store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	e := newTestServer(t, h, store)

	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	loginRec := httptest.NewRecorder()
	e.ServeHTTP(loginRec, loginReq)

	redirectURL, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid redirect URL: %v", err)
	}
	state := redirectURL.Query().Get("state")
	challenge := redirectURL.Query().Get("code_challenge")
	if redirectURL.Query().Get("code_challenge_method") != "S256" || challenge == "" {
		t.Fatalf("confidential client login missing S256 PKCE challenge: %s", redirectURL.RawQuery)
	}

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(state)+"&code=auth-code-456", nil)
	for _, ck := range loginRec.Result().Cookies() {
		cbReq.AddCookie(ck)
	}
	cbRec := httptest.NewRecorder()
	e.ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("callback status = %d, want %d", cbRec.Code, http.StatusTemporaryRedirect)
	}
	calls := mock.tokenCalls()
	if len(calls) != 1 {
		t.Fatalf("token endpoint calls = %d, want 1", len(calls))
	}
	if got := oauth2.S256ChallengeFromVerifier(calls[0].Form.Get("code_verifier")); got != challenge {
		t.Errorf("S256(code_verifier) = %q, want code_challenge %q", got, challenge)
	}
	if calls[0].AuthHeader == "" && calls[0].Form.Get("client_secret") == "" {
		t.Error("expected client credentials to be sent for confidential client")
	}
}

func TestOAuthPKCE_MissingVerifier(t *testing.T) {
	const clientID = "burrito-public"
	const cookieName = "burrito_session"

	mock := newMockOIDCProvider(t, clientID)
	cfg := &config.Config{
		Server: config.ServerConfig{
			OIDC: config.OIDCConfig{
				Enabled:     true,
				IssuerURL:   mock.server.URL,
				ClientID:    clientID,
				RedirectURL: "https://burrito.example.com/auth/callback",
				Scopes:      []string{"openid"},
			},
		},
	}

	h, err := New(cfg, context.Background(), nil, cookieName)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	e := newTestServer(t, h, store)
	e.GET("/seed-state-only", func(c *echo.Context) error {
		sess, err := session.Get(cookieName, c)
		if err != nil {
			return err
		}
		sess.Values["oauth_state"] = "known-state"
		return sess.Save(c.Request(), c.Response())
	})

	seedRec := httptest.NewRecorder()
	e.ServeHTTP(seedRec, httptest.NewRequest(http.MethodGet, "/seed-state-only", nil))

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/callback?state=known-state&code=auth-code-789", nil)
	for _, ck := range seedRec.Result().Cookies() {
		cbReq.AddCookie(ck)
	}
	cbRec := httptest.NewRecorder()
	e.ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("callback status = %d, want %d", cbRec.Code, http.StatusBadRequest)
	}
	if len(mock.tokenCalls()) != 0 {
		t.Fatalf("token endpoint called %d times, want 0", len(mock.tokenCalls()))
	}
}

func TestClaimsSatisfyRequirements(t *testing.T) {
	tests := []struct {
		name     string
		claims   map[string]interface{}
		required map[string][]string
		want     bool
	}{
		{
			name:     "no required claims always passes",
			claims:   map[string]interface{}{},
			required: nil,
			want:     true,
		},
		{
			name:     "missing claim fails",
			claims:   map[string]interface{}{"email": "user@example.com"},
			required: map[string][]string{"groups": {"burrito-admins"}},
			want:     false,
		},
		{
			name:     "string claim matches",
			claims:   map[string]interface{}{"role": "admin"},
			required: map[string][]string{"role": {"admin", "operator"}},
			want:     true,
		},
		{
			name:     "string claim mismatch",
			claims:   map[string]interface{}{"role": "viewer"},
			required: map[string][]string{"role": {"admin", "operator"}},
			want:     false,
		},
		{
			name: "array claim matches one of the allowed values",
			claims: map[string]interface{}{
				"groups": []interface{}{"engineering", "burrito-admins"},
			},
			required: map[string][]string{"groups": {"burrito-admins"}},
			want:     true,
		},
		{
			name: "array claim mismatch",
			claims: map[string]interface{}{
				"groups": []interface{}{"engineering", "sales"},
			},
			required: map[string][]string{"groups": {"burrito-admins"}},
			want:     false,
		},
		{
			name: "multiple required claims must all be satisfied",
			claims: map[string]interface{}{
				"role":   "admin",
				"groups": []interface{}{"engineering"},
			},
			required: map[string][]string{
				"role":   {"admin"},
				"groups": {"burrito-admins"},
			},
			want: false,
		},
		{
			name: "multiple required claims all satisfied",
			claims: map[string]interface{}{
				"role":   "admin",
				"groups": []interface{}{"burrito-admins"},
			},
			required: map[string][]string{
				"role":   {"admin"},
				"groups": {"burrito-admins"},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := claimsSatisfyRequirements(tt.claims, tt.required)
			if got != tt.want {
				t.Errorf("claimsSatisfyRequirements() = %v, want %v", got, tt.want)
			}
		})
	}
}
