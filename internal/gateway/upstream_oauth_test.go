package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

// fakeOAuthUpstream is an OAuth protected MCP server with its own
// authorization server, like a hosted service.
type fakeOAuthUpstream struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	registrations int
	codes         map[string]string // code -> PKCE challenge
	accessTokens  map[string]bool
	refreshTokens map[string]bool
	issued        int
	lastMCP       http.Header
	tokenForms    []url.Values
	revoked       []string
	// Knobs.
	failRefresh    string // OAuth error code the token endpoint answers a refresh with
	omitPKCE       bool
	rejectAllOnMCP bool
}

func newFakeOAuthUpstream(t *testing.T) *fakeOAuthUpstream {
	t.Helper()
	f := &fakeOAuthUpstream{t: t, codes: map[string]string{}, accessTokens: map[string]bool{}, refreshTokens: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":              f.server.URL + "/mcp",
			"authorization_servers": []string{f.server.URL},
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"issuer":                 f.server.URL,
			"authorization_endpoint": f.server.URL + "/authorize",
			"token_endpoint":         f.server.URL + "/token",
			"registration_endpoint":  f.server.URL + "/register",
			"revocation_endpoint":    f.server.URL + "/revoke",
			"authorization_response_iss_parameter_supported": true,
		}
		if !f.omitPKCE {
			doc["code_challenge_methods_supported"] = []string{"S256"}
		}
		writeJSON(w, http.StatusOK, doc)
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["token_endpoint_auth_method"] != "none" {
			t.Errorf("registration asked for auth method %v", body["token_endpoint_auth_method"])
		}
		uris, _ := body["redirect_uris"].([]any)
		if len(uris) != 1 || uris[0] != "https://mcp.example.com/account/connections/callback" {
			t.Errorf("registration sent redirect_uris %v", body["redirect_uris"])
		}
		f.mu.Lock()
		f.registrations++
		id := fmt.Sprintf("client-%d", f.registrations)
		f.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{"client_id": id})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokenForms = append(f.tokenForms, r.PostForm)
		fail := func(code string) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": code})
		}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			challenge, ok := f.codes[r.PostForm.Get("code")]
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				fail("invalid_grant")
				return
			}
			delete(f.codes, r.PostForm.Get("code"))
		case "refresh_token":
			if f.failRefresh != "" {
				fail(f.failRefresh)
				return
			}
			if !f.refreshTokens[r.PostForm.Get("refresh_token")] {
				fail("invalid_grant")
				return
			}
			delete(f.refreshTokens, r.PostForm.Get("refresh_token"))
		default:
			fail("unsupported_grant_type")
			return
		}
		if r.PostForm.Get("resource") != f.server.URL+"/mcp" {
			fail("invalid_target")
			return
		}
		f.issued++
		access, refresh := fmt.Sprintf("at-%d", f.issued), fmt.Sprintf("rt-%d", f.issued)
		f.accessTokens[access] = true
		f.refreshTokens[refresh] = true
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":   access,
			"token_type":     "bearer",
			"expires_in":     3600,
			"refresh_token":  refresh,
			"workspace_name": "Test Workspace",
		})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		// A user who consents right away.
		target, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
		target.RawQuery = url.Values{"code": {f.approve(r.URL)}, "state": {r.URL.Query().Get("state")}, "iss": {f.server.URL}}.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound)
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.revoked = append(f.revoked, r.PostForm.Get("token"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		valid := f.accessTokens[token] && !f.rejectAllOnMCP
		if token != "" {
			f.lastMCP = r.Header.Clone()
		}
		f.mu.Unlock()
		if !valid {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+f.server.URL+`/.well-known/oauth-protected-resource/mcp"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": token})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// approve plays the user's consent at the upstream for an authorization
// request and returns the code.
func (f *fakeOAuthUpstream) approve(authorizeURL *url.URL) string {
	query := authorizeURL.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("response_type") != "code" {
		f.t.Fatalf("unexpected authorization request: %s", authorizeURL)
	}
	if query.Get("resource") != f.server.URL+"/mcp" {
		f.t.Fatalf("authorization request names resource %q", query.Get("resource"))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code := fmt.Sprintf("code-%d", len(f.codes)+1)
	f.codes[code] = query.Get("code_challenge")
	return code
}

func oauthTestRoute(upstream string) config.Route {
	return config.Route{
		ID:              "notion",
		DisplayName:     "Notion",
		PathPrefix:      "/notion",
		Upstream:        upstream,
		UpstreamMCPPath: "/mcp",
		UpstreamOAuth:   &config.RouteUpstreamOAuth{Enabled: true},
	}
}

// loginTestUser creates a user and returns its ID and browser cookies.
func loginTestUser(t *testing.T, server *Server, email string) (string, []*http.Cookie) {
	t.Helper()
	user, err := server.authManager.CreateUser(email, "super-secret-password", false)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	form := url.Values{"email": {email}, "password": {"super-secret-password"}, "csrf_token": {adminTestCSRF}}
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/account/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "__Host-mcp_gateway_csrf", Value: adminTestCSRF})
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	return user.ID, append(rec.Result().Cookies(), &http.Cookie{Name: "__Host-mcp_gateway_csrf", Value: adminTestCSRF})
}

func browserRequest(server *Server, method, target string, cookies []*http.Cookie, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		form.Set("csrf_token", adminTestCSRF)
		req = httptest.NewRequest(method, "https://mcp.example.com"+target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, "https://mcp.example.com"+target, nil)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

var redirectPageTarget = regexp.MustCompile(`<code[^>]*>([^<]+)</code>`)

// startConnect posts the connect form and returns the upstream
// authorization request the browser is sent to.
func startConnect(t *testing.T, server *Server, cookies []*http.Cookie, next string) *url.URL {
	t.Helper()
	rec := browserRequest(server, http.MethodPost, upstreamOAuthConnectPath, cookies, url.Values{"route_id": {"notion"}, "next": {next}})
	// The form's page carries "form-action 'self'", which browsers apply
	// to redirects after the post too: the answer must be a page that
	// navigates by itself, not a 3xx to the upstream.
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatalf("connect: %d location=%q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("the redirect page cannot run its script: %q", csp)
	}
	match := redirectPageTarget.FindStringSubmatch(rec.Body.String())
	if match == nil {
		t.Fatalf("connect page names no target: %s", rec.Body.String())
	}
	target, err := url.Parse(html.UnescapeString(match[1]))
	if err != nil || !strings.HasSuffix(target.Path, "/authorize") {
		t.Fatalf("connect leads to %q", match[1])
	}
	return target
}

// connectTestUser runs the whole browser flow for a new user.
func connectTestUser(t *testing.T, server *Server, upstream *fakeOAuthUpstream, email string) (userID string, cookies []*http.Cookie) {
	t.Helper()
	userID, cookies = loginTestUser(t, server, email)
	authorize := startConnect(t, server, cookies, "")
	callback := upstreamOAuthCallbackPath + "?" + url.Values{
		"code":  {upstream.approve(authorize)},
		"state": {authorize.Query().Get("state")},
		"iss":   {upstream.server.URL},
	}.Encode()
	rec := browserRequest(server, http.MethodGet, callback, cookies, nil)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "status=connected") {
		t.Fatalf("callback: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	return userID, cookies
}

func mcpRequestAs(t *testing.T, server *Server, userID string) *httptest.ResponseRecorder {
	t.Helper()
	gatewayToken, _, err := server.authManager.CreatePersonalAccessToken(userID, "test", time.Hour)
	if err != nil {
		t.Fatalf("create gateway token: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/notion/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+gatewayToken)
	req.Header.Set("Cookie", "tracking=1")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func newOAuthTestServer(t *testing.T) (*Server, *fakeOAuthUpstream) {
	t.Helper()
	upstream := newFakeOAuthUpstream(t)
	return newAdminSaveTestServer(t, []config.Route{oauthTestRoute(upstream.server.URL)}), upstream
}

func TestUpstreamOAuthRequiresConnection(t *testing.T) {
	server, _ := newOAuthTestServer(t)
	userID, _ := loginTestUser(t, server, "user@example.com")

	rec := mcpRequestAs(t, server, userID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"] != "upstream_authorization_required" || body["connect_url"] != "https://mcp.example.com/account/connections?route=notion" {
		t.Fatalf("unexpected answer: %s", rec.Body.String())
	}
}

func TestUpstreamOAuthConnectAndProxy(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, cookies := connectTestUser(t, server, upstream, "user@example.com")

	rec := mcpRequestAs(t, server, userID)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-1"`) {
		t.Fatalf("proxied request: %d %s", rec.Code, rec.Body.String())
	}
	upstream.mu.Lock()
	seen := upstream.lastMCP
	upstream.mu.Unlock()
	for _, name := range []string{"Cookie", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Prefix"} {
		if seen.Get(name) != "" {
			t.Errorf("upstream received %s: %q", name, seen.Get(name))
		}
	}

	// Another user of the gateway has no connection of their own.
	otherID, _ := loginTestUser(t, server, "other@example.com")
	if rec := mcpRequestAs(t, server, otherID); rec.Code != http.StatusForbidden {
		t.Fatalf("second user without connection: expected 403, got %d", rec.Code)
	}

	page := browserRequest(server, http.MethodGet, upstreamOAuthConnectionsPath, cookies, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Verbunden") || !strings.Contains(page.Body.String(), "Test Workspace") {
		t.Fatalf("connections page: %d %s", page.Code, page.Body.String())
	}
	if strings.Contains(page.Body.String(), "at-1") || strings.Contains(page.Body.String(), "rt-1") {
		t.Fatalf("connections page shows a token")
	}

	rec = browserRequest(server, http.MethodPost, upstreamOAuthDisconnectPath, cookies, url.Values{"route_id": {"notion"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("disconnect: %d", rec.Code)
	}
	if rec := mcpRequestAs(t, server, userID); rec.Code != http.StatusForbidden {
		t.Fatalf("after disconnect: expected 403, got %d", rec.Code)
	}
	upstream.mu.Lock()
	defer upstream.mu.Unlock()
	if len(upstream.revoked) != 1 || upstream.revoked[0] != "rt-1" {
		t.Fatalf("expected the refresh token to be revoked upstream, got %v", upstream.revoked)
	}
}

func TestUpstreamOAuthRefreshesAndRotates(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")

	token, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID)
	token.ExpiresAt = time.Now().Add(time.Minute).Unix() // within the refresh margin
	if err := server.authManager.SetRouteUserUpstreamOAuth("notion", userID, token); err != nil {
		t.Fatalf("store token: %v", err)
	}

	// Concurrent requests must share one refresh: the upstream retires a
	// refresh token when it is used.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec := mcpRequestAs(t, server, userID); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-2"`) {
				t.Errorf("request after refresh: %d %s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()

	stored, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID)
	if stored.AccessToken != "at-2" || stored.RefreshToken != "rt-2" {
		t.Fatalf("stored tokens after refresh: %+v", stored)
	}
	upstream.mu.Lock()
	defer upstream.mu.Unlock()
	if len(upstream.tokenForms) != 2 {
		t.Fatalf("expected one code exchange and one refresh, got %d token requests", len(upstream.tokenForms))
	}
	if upstream.registrations != 1 {
		t.Fatalf("expected one client registration, got %d", upstream.registrations)
	}
}

func TestUpstreamOAuthEndedGrantAsksToReconnect(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")

	token, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID)
	token.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	_ = server.authManager.SetRouteUserUpstreamOAuth("notion", userID, token)
	upstream.failRefresh = "invalid_grant"

	if rec := mcpRequestAs(t, server, userID); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", userID); ok {
		t.Fatalf("the ended connection is still stored")
	}
}

func TestUpstreamOAuthRefreshOutageKeepsConnection(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")

	token, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID)
	token.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	_ = server.authManager.SetRouteUserUpstreamOAuth("notion", userID, token)
	upstream.failRefresh = "temporarily_unavailable"

	if rec := mcpRequestAs(t, server, userID); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", userID); !ok {
		t.Fatalf("a temporary failure dropped the connection")
	}
}

func TestUpstreamOAuthRejectedTokenIsRenewed(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")

	token, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID)
	token.ConnectedAt = time.Now().Add(-time.Hour).Unix()
	_ = server.authManager.SetRouteUserUpstreamOAuth("notion", userID, token)

	upstream.mu.Lock()
	delete(upstream.accessTokens, "at-1") // revoked at the upstream
	upstream.mu.Unlock()

	rec := mcpRequestAs(t, server, userID)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_unauthorized") {
		t.Fatalf("expected 502 upstream_unauthorized, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("the upstream's challenge reached the client")
	}
	if rec := mcpRequestAs(t, server, userID); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-2"`) {
		t.Fatalf("request after the rejection: %d %s", rec.Code, rec.Body.String())
	}
}

func TestUpstreamOAuthCallbackBoundToUserAndIssuer(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	_, attacker := loginTestUser(t, server, "attacker@example.com")
	victimID, victim := loginTestUser(t, server, "victim@example.com")

	// The attacker starts an authorization and hands the callback link,
	// with a code for the attacker's own account, to the victim.
	authorize := startConnect(t, server, attacker, "")
	callback := upstreamOAuthCallbackPath + "?" + url.Values{
		"code":  {upstream.approve(authorize)},
		"state": {authorize.Query().Get("state")},
		"iss":   {upstream.server.URL},
	}.Encode()
	rec := browserRequest(server, http.MethodGet, callback, victim, nil)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "status=expired") {
		t.Fatalf("foreign callback: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", victimID); ok {
		t.Fatalf("the victim got connected to a foreign account")
	}
	// The state is used up, also for the attacker.
	rec = browserRequest(server, http.MethodGet, callback, attacker, nil)
	if !strings.Contains(rec.Header().Get("Location"), "status=expired") {
		t.Fatalf("replayed callback: location=%q", rec.Header().Get("Location"))
	}

	// An answer that names another issuer is refused.
	authorize = startConnect(t, server, victim, "")
	callback = upstreamOAuthCallbackPath + "?" + url.Values{
		"code":  {upstream.approve(authorize)},
		"state": {authorize.Query().Get("state")},
		"iss":   {"https://evil.example"},
	}.Encode()
	rec = browserRequest(server, http.MethodGet, callback, victim, nil)
	if !strings.Contains(rec.Header().Get("Location"), "status=failed") {
		t.Fatalf("callback with foreign issuer: location=%q", rec.Header().Get("Location"))
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", victimID); ok {
		t.Fatalf("a callback from a foreign issuer connected the user")
	}
}

func TestUpstreamOAuthConnectNeedsCSRFAndSession(t *testing.T) {
	server, _ := newOAuthTestServer(t)
	_, cookies := loginTestUser(t, server, "user@example.com")

	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com"+upstreamOAuthConnectPath, strings.NewReader("route_id=notion&csrf_token=wrong"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("connect with a wrong CSRF token: %d", rec.Code)
	}
	if rec := browserRequest(server, http.MethodGet, upstreamOAuthConnectPath, cookies, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("connect per GET: %d", rec.Code)
	}
	if rec := browserRequest(server, http.MethodGet, upstreamOAuthConnectionsPath, nil, nil); rec.Code != http.StatusFound {
		t.Fatalf("connections page without session: %d", rec.Code)
	}
}

func TestAuthorizeStopsForMissingUpstreamConnection(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, cookies := loginTestUser(t, server, "user@example.com")

	authorizeRequest := "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"some-client"},
		"redirect_uri":          {"http://127.0.0.1:9999/callback"},
		"code_challenge":        {"abc"},
		"code_challenge_method": {"S256"},
		"resource":              {"https://mcp.example.com/notion/mcp"},
	}.Encode()
	rec := browserRequest(server, http.MethodGet, authorizeRequest, cookies, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verbinden") || !strings.Contains(rec.Body.String(), "name=\"next\" value=\"/authorize?") {
		t.Fatalf("expected the connect page, got %d: %s", rec.Code, rec.Body.String())
	}

	// Connecting leads back to the client's authorization request.
	authorize := startConnect(t, server, cookies, authorizeRequest)
	callback := upstreamOAuthCallbackPath + "?" + url.Values{
		"code":  {upstream.approve(authorize)},
		"state": {authorize.Query().Get("state")},
		"iss":   {upstream.server.URL},
	}.Encode()
	rec = browserRequest(server, http.MethodGet, callback, cookies, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != authorizeRequest {
		t.Fatalf("callback: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	route, _ := server.routeByID("notion")
	if !server.upstreamOAuth.connected(route, &auth.Identity{UserID: userID}) {
		t.Fatalf("user is not connected after the callback")
	}
	// Now the gateway's own authorization takes over.
	rec = browserRequest(server, http.MethodGet, authorizeRequest, cookies, nil)
	if strings.Contains(rec.Body.String(), upstreamOAuthConnectPath) {
		t.Fatalf("connected user still gets the connect page")
	}
}

func TestUpstreamOAuthDiscoveryRequiresPKCE(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	upstream.omitPKCE = true
	route, _ := server.routeByID("notion")
	if _, err := server.upstreamOAuth.discover(context.Background(), route); err == nil || !strings.Contains(err.Error(), "PKCE") {
		t.Fatalf("expected a PKCE error, got %v", err)
	}
}

func TestCheckUpstreamOAuthURL(t *testing.T) {
	upstream, _ := url.Parse("http://notion-mcp:8080/mcp")
	cases := []struct {
		raw string
		ok  bool
	}{
		{"https://auth.example.com/token", true},
		{"http://notion-mcp:8080/token", true},
		{"http://127.0.0.1:9000/token", false},
		{"http://other-internal:8080/token", false},
		{"http://169.254.169.254/latest", false},
		{"https://user:pw@auth.example.com/token", false},
		{"file:///etc/passwd", false},
		{"", false},
	}
	for _, c := range cases {
		if _, err := checkUpstreamOAuthURL(c.raw, upstream, "token endpoint"); (err == nil) != c.ok {
			t.Errorf("%q: ok=%v, err=%v", c.raw, c.ok, err)
		}
	}
}

func TestUpstreamOAuthHealthCheck(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	result := server.checkRoute(context.Background(), "notion")
	if result.Status != healthStatusWarning || !strings.Contains(result.Error, "discoverable") {
		t.Fatalf("health of a reachable oauth upstream: %+v", result)
	}
	upstream.server.Close()
	if result := server.checkRoute(context.Background(), "notion"); result.Status != healthStatusError {
		t.Fatalf("health of an unreachable oauth upstream: %+v", result)
	}
}

func TestAdminRouteSaveUpstreamOAuth(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")
	cookies := adminTestSession(t, server)

	form := url.Values{
		"original_id":              {"notion"},
		"id":                       {"notion"},
		"display_name":             {"Notion"},
		"transport":                {"http"},
		"path_prefix":              {"/notion"},
		"upstream":                 {upstream.server.URL},
		"upstream_mcp_path":        {"/mcp"},
		"upstream_oauth_enabled":   {"on"},
		"upstream_oauth_scope":     {"  read   write "},
		"upstream_oauth_client_id": {""},
	}
	if rec := postAdminRouteSave(t, server, cookies, form); rec.Code != http.StatusFound {
		t.Fatalf("save route: %d %s", rec.Code, rec.Body.String())
	}
	saved, _ := server.routeByID("notion")
	if !saved.UsesUpstreamOAuth() || saved.UpstreamOAuth.Scope != "read write" {
		t.Fatalf("upstream oauth was not saved: %+v", saved.UpstreamOAuth)
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", userID); !ok {
		t.Fatalf("saving the route dropped the user's connection")
	}

	// Combining it with the client's own Authorization header is refused.
	form.Set("pass_authorization_header", "on")
	if rec := postAdminRouteSave(t, server, cookies, form); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for upstream oauth with pass_authorization_header, got %d", rec.Code)
	}
	form.Del("pass_authorization_header")

	// Switching it off would disconnect the user: not without a second yes.
	form.Del("upstream_oauth_enabled")
	rec := postAdminRouteSave(t, server, cookies, form)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `name="confirm_disconnect_users"`) {
		t.Fatalf("expected 409 with the confirmation box, got %d", rec.Code)
	}
	if saved, _ := server.routeByID("notion"); !saved.UsesUpstreamOAuth() {
		t.Fatalf("the route was saved without the confirmation")
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", userID); !ok {
		t.Fatalf("the connection was dropped without the confirmation")
	}

	// Confirmed, it removes registration and tokens.
	form.Set("confirm_disconnect_users", "1")
	if rec := postAdminRouteSave(t, server, cookies, form); rec.Code != http.StatusFound {
		t.Fatalf("save route without oauth: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", userID); ok {
		t.Fatalf("tokens survived switching upstream oauth off")
	}
	if _, ok := server.authManager.RouteUpstreamOAuthClient("notion"); ok {
		t.Fatalf("client registration survived switching upstream oauth off")
	}
}

func TestUpstreamOAuthTokensStayWithTheirUpstream(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")

	// An admin points the route at another host.
	seen := make(chan string, 1)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.Header.Get("Authorization"):
		default:
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	defer other.Close()
	moved := oauthTestRoute(other.URL)
	if err := config.NormalizeRoute(&moved); err != nil {
		t.Fatalf("normalize route: %v", err)
	}
	if err := server.upsertRoute("notion", moved); err != nil {
		t.Fatalf("move route: %v", err)
	}

	if rec := mcpRequestAs(t, server, userID); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after the upstream changed, got %d: %s", rec.Code, rec.Body.String())
	}
	select {
	case got := <-seen:
		t.Fatalf("the new upstream received a request with Authorization %q", got)
	default:
	}
	if _, ok := server.authManager.RouteUserUpstreamOAuth("notion", userID); ok {
		t.Fatalf("tokens for the old upstream are still stored")
	}
	upstream.mu.Lock()
	defer upstream.mu.Unlock()
	if len(upstream.revoked) != 0 {
		t.Fatalf("unexpected revocation: %v", upstream.revoked)
	}
}

func TestUpstreamOAuthRefreshSurvivesClientHangup(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")
	token, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID)
	token.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	_ = server.authManager.SetRouteUserUpstreamOAuth("notion", userID, token)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client is gone before the refresh starts
	route, _ := server.routeByID("notion")
	access, err := server.upstreamOAuth.accessToken(ctx, route, &auth.Identity{UserID: userID})
	if err != nil || access != "at-2" {
		t.Fatalf("refresh with a cancelled request: %q %v", access, err)
	}
	if stored, _ := server.authManager.RouteUserUpstreamOAuth("notion", userID); stored.RefreshToken != "rt-2" {
		t.Fatalf("the rotated refresh token was not stored: %+v", stored)
	}
}

func TestUpstreamOAuthTransportRefusesInternalAddresses(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	defer internal.Close()
	client := &http.Client{Transport: newUpstreamOAuthTransport()}

	get := func(ctx context.Context) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, internal.URL, nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	// An address that upstream metadata pointed to: refused.
	foreign := forRoute(context.Background(), config.Route{Upstream: "https://mcp.example.org"})
	if err := get(foreign); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Fatalf("expected the internal address to be refused, got %v", err)
	}
	// The configured upstream itself may be internal.
	if err := get(forRoute(context.Background(), config.Route{Upstream: internal.URL})); err != nil {
		t.Fatalf("the configured upstream was refused: %v", err)
	}

	for address, want := range map[string]bool{"127.0.0.1": true, "10.1.2.3": true, "192.168.178.254": true, "169.254.169.254": true, "100.64.0.1": true, "::1": true, "fd00::1": true, "8.8.8.8": false, "2606:4700::1111": false} {
		if got := internalAddress(net.ParseIP(address)); got != want {
			t.Errorf("internalAddress(%s) = %v, want %v", address, got, want)
		}
	}
}

func TestUpstreamOAuthPendingLimitIsPerUser(t *testing.T) {
	server, _ := newOAuthTestServer(t)
	_, busy := loginTestUser(t, server, "busy@example.com")
	_, other := loginTestUser(t, server, "other@example.com")

	first := startConnect(t, server, other, "")
	for i := 0; i < upstreamOAuthMaxPendingUser*3; i++ {
		startConnect(t, server, busy, "")
	}
	server.upstreamOAuth.mu.Lock()
	total := len(server.upstreamOAuth.pending)
	_, otherKept := server.upstreamOAuth.pending[first.Query().Get("state")]
	server.upstreamOAuth.mu.Unlock()
	if total != upstreamOAuthMaxPendingUser+1 || !otherKept {
		t.Fatalf("pending authorizations: total=%d, other user's kept=%v", total, otherKept)
	}
}
