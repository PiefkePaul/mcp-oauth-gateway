package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/secretsfile"
)

// Routes with upstream_oauth.external_origin: the service runs inside the
// gateway's network and names itself under an address that does not even
// resolve from the gateway (the tests' external origin has no DNS entry).
// Whatever works here was therefore fetched at the internal upstream.

const (
	externalTestOrigin    = "https://dienst.lan.example:8443"
	externalTestIssuer    = externalTestOrigin + "/api/v1/oauth"
	externalTestResource  = externalTestOrigin + "/api/mcp"
	externalTestClientID  = "gateway-client"
	externalTestSecretKey = "SECRETS_OAUTH_CLIENT_SECRET"
	externalTestSecret    = "s3cr3t-value-do-not-log"
)

type externalClientCall struct {
	Path      string
	Host      string
	BasicUser string
	BasicPass string
	HasBasic  bool
	Form      url.Values
}

// fakeExternalService is a self-hosted service like a secrets manager: MCP
// endpoint and authorization server on one backend, every value in its
// metadata built from its configured site address, issuer with a path, no
// dynamic registration, web interface (HTML) on every unknown path.
type fakeExternalService struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	paths         map[string]int
	hosts         map[string]bool
	tokenCalls    []externalClientCall
	revokeCalls   []externalClientCall
	codes         map[string]string
	accessTokens  map[string]bool
	refreshTokens map[string]bool
	issued        int
	// Knobs.
	authMethod  string // how the client has to authenticate
	failRefresh string // OAuth error code a refresh is answered with
	resourceDoc func(doc map[string]any)
	serverDoc   func(doc map[string]any)
	challenge   string
}

func newFakeExternalService(t *testing.T) *fakeExternalService {
	t.Helper()
	f := &fakeExternalService{
		t: t, paths: map[string]int{}, hosts: map[string]bool{},
		codes: map[string]string{}, accessTokens: map[string]bool{}, refreshTokens: map[string]bool{},
		authMethod: config.UpstreamOAuthAuthBasic,
		challenge:  externalTestOrigin + "/.well-known/oauth-protected-resource/api/mcp",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The web interface answers everything else, also the well-known
		// paths without suffix, with a page and status 200.
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><title>Service</title>"))
	})
	mux.HandleFunc("/.well-known/oauth-protected-resource/api/mcp", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{"resource": externalTestResource, "authorization_servers": []string{externalTestIssuer}}
		f.mu.Lock()
		if f.resourceDoc != nil {
			f.resourceDoc(doc)
		}
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, doc)
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/api/v1/oauth", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"issuer":                                         externalTestIssuer,
			"authorization_endpoint":                         externalTestIssuer + "/authorize",
			"token_endpoint":                                 externalTestIssuer + "/token",
			"revocation_endpoint":                            externalTestIssuer + "/revoke",
			"code_challenge_methods_supported":               []string{"S256"},
			"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
			"client_id_metadata_document_supported":          true,
			"authorization_response_iss_parameter_supported": true,
		}
		f.mu.Lock()
		if f.serverDoc != nil {
			f.serverDoc(doc)
		}
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, doc)
	})
	// authenticated records the call and checks the client's credentials.
	authenticated := func(r *http.Request, into *[]externalClientCall) bool {
		_ = r.ParseForm()
		call := externalClientCall{Path: r.URL.Path, Host: r.Host, Form: r.PostForm}
		call.BasicUser, call.BasicPass, call.HasBasic = r.BasicAuth()
		*into = append(*into, call)
		if f.authMethod == config.UpstreamOAuthAuthPost {
			return !call.HasBasic && r.PostForm.Get("client_id") == externalTestClientID && r.PostForm.Get("client_secret") == externalTestSecret
		}
		return call.HasBasic && call.BasicUser == externalTestClientID && call.BasicPass == externalTestSecret && r.PostForm.Get("client_secret") == ""
	}
	mux.HandleFunc("/api/v1/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !authenticated(r, &f.tokenCalls) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
		fail := func(code string) { writeJSON(w, http.StatusBadRequest, map[string]any{"error": code}) }
		if f.failRefresh != "" && r.PostForm.Get("grant_type") == "refresh_token" {
			fail(f.failRefresh)
			return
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
			if !f.refreshTokens[r.PostForm.Get("refresh_token")] {
				fail("invalid_grant")
				return
			}
			delete(f.refreshTokens, r.PostForm.Get("refresh_token"))
		default:
			fail("unsupported_grant_type")
			return
		}
		f.issued++
		access, refresh := fmt.Sprintf("at-%d", f.issued), fmt.Sprintf("rt-%d", f.issued)
		f.accessTokens[access] = true
		f.refreshTokens[refresh] = true
		writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": refresh})
	})
	mux.HandleFunc("/api/v1/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !authenticated(r, &f.revokeCalls) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/mcp", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		valid := f.accessTokens[token]
		challenge := f.challenge
		f.mu.Unlock()
		if !valid {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+challenge+`"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": token})
	})
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths[r.URL.Path]++
		f.hosts[r.Host] = true
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeExternalService) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paths[path]
}

func (f *fakeExternalService) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// approve plays the user's consent in a browser inside the LAN.
func (f *fakeExternalService) approve(authorize *url.URL) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	code := fmt.Sprintf("code-%d", len(f.codes)+1)
	f.codes[code] = authorize.Query().Get("code_challenge")
	return code
}

func externalTestRoute(upstream string) config.Route {
	return config.Route{
		ID:              "secrets",
		DisplayName:     "Secrets",
		PathPrefix:      "/secrets",
		Upstream:        upstream,
		UpstreamMCPPath: "/api/mcp",
		UpstreamOAuth: &config.RouteUpstreamOAuth{
			Enabled:         true,
			ExternalOrigin:  externalTestOrigin,
			ClientID:        externalTestClientID,
			ClientSecretKey: externalTestSecretKey,
		},
	}
}

type externalFixture struct {
	server      *Server
	service     *fakeExternalService
	secretsPath string
}

func newExternalFixtureWith(t *testing.T, change func(*config.Route)) externalFixture {
	t.Helper()
	service := newFakeExternalService(t)
	route := externalTestRoute(service.server.URL)
	if change != nil {
		change(&route)
	}
	server := newAdminSaveTestServer(t, []config.Route{route})
	path := filepath.Join(t.TempDir(), "gateway-routes.env")
	fixture := externalFixture{server: server, service: service, secretsPath: path}
	fixture.writeSecrets(t, externalTestSecretKey+"='"+externalTestSecret+"'\n")
	server.cfg.RouteSecrets = config.RouteSecretsConfig{File: path, Reload: time.Second}
	server.routeSecrets = secretsfile.Open(path)
	return fixture
}

func newExternalFixture(t *testing.T) externalFixture { return newExternalFixtureWith(t, nil) }

func (f externalFixture) writeSecrets(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(f.secretsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if f.server.routeSecrets != nil {
		f.server.routeSecrets.Reload()
	}
}

func (f externalFixture) route(t *testing.T) config.Route {
	t.Helper()
	route, ok := f.server.routeByID("secrets")
	if !ok {
		t.Fatalf("route disappeared")
	}
	return route
}

// startExternalConnect posts the connect form and returns the page's status
// and, if the gateway sends the browser on, the authorization request.
func (f externalFixture) startConnect(t *testing.T, cookies []*http.Cookie) (*httptest.ResponseRecorder, *url.URL) {
	t.Helper()
	rec := browserRequest(f.server, http.MethodPost, upstreamOAuthConnectPath, cookies, url.Values{"route_id": {"secrets"}})
	match := redirectPageTarget.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || match == nil {
		return rec, nil
	}
	target, err := url.Parse(html.UnescapeString(match[1]))
	if err != nil {
		t.Fatalf("connect leads to %q", match[1])
	}
	return rec, target
}

func (f externalFixture) callback(cookies []*http.Cookie, values url.Values) string {
	rec := browserRequest(f.server, http.MethodGet, upstreamOAuthCallbackPath+"?"+values.Encode(), cookies, nil)
	return rec.Header().Get("Location")
}

func (f externalFixture) connect(t *testing.T, email string) (string, []*http.Cookie) {
	t.Helper()
	userID, cookies := loginTestUser(t, f.server, email)
	rec, authorize := f.startConnect(t, cookies)
	if authorize == nil {
		t.Fatalf("connect: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	location := f.callback(cookies, url.Values{"code": {f.service.approve(authorize)}, "state": {authorize.Query().Get("state")}, "iss": {externalTestIssuer}})
	if !strings.Contains(location, "status=connected") {
		t.Fatalf("callback: location=%q", location)
	}
	return userID, cookies
}

func (f externalFixture) mcp(t *testing.T, userID string) *httptest.ResponseRecorder {
	t.Helper()
	gatewayToken, _, err := f.server.authManager.CreatePersonalAccessToken(userID, "test", time.Hour)
	if err != nil {
		t.Fatalf("create gateway token: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/secrets/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+gatewayToken)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func (f externalFixture) expireToken(t *testing.T, userID string, expiresAt time.Time) {
	t.Helper()
	token, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID)
	if !ok {
		t.Fatalf("no stored connection")
	}
	token.ExpiresAt = expiresAt.Unix()
	if err := f.server.authManager.SetRouteUserUpstreamOAuth("secrets", userID, token); err != nil {
		t.Fatal(err)
	}
}

// captureLog collects everything the gateway logs during the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buffer)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &buffer
}

func TestExternalOriginConnectRefreshProxyAndDisconnect(t *testing.T) {
	logs := captureLog(t)
	f := newExternalFixture(t)
	userID, cookies := loginTestUser(t, f.server, "user@example.com")

	// The browser is sent to the external authorize endpoint, unchanged.
	rec, authorize := f.startConnect(t, cookies)
	if authorize == nil {
		t.Fatalf("connect: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if got := authorize.Scheme + "://" + authorize.Host + authorize.Path; got != externalTestIssuer+"/authorize" {
		t.Fatalf("the browser is sent to %q", got)
	}
	query := authorize.Query()
	if query.Get("resource") != externalTestResource || query.Get("client_id") != externalTestClientID ||
		query.Get("redirect_uri") != "https://mcp.example.com/account/connections/callback" || query.Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected authorization request: %s", authorize)
	}
	if strings.Contains(authorize.String(), externalTestSecret) {
		t.Fatalf("the client secret is in the browser's address")
	}
	location := f.callback(cookies, url.Values{"code": {f.service.approve(authorize)}, "state": {query.Get("state")}, "iss": {externalTestIssuer}})
	if !strings.Contains(location, "status=connected") {
		t.Fatalf("callback: location=%q", location)
	}

	// Metadata was read at the internal upstream, under the external
	// paths. The well-known paths without suffix answer with a page and
	// are not even needed.
	for _, path := range []string{"/.well-known/oauth-protected-resource/api/mcp", "/.well-known/oauth-authorization-server/api/v1/oauth", "/api/v1/oauth/token"} {
		if f.service.count(path) == 0 {
			t.Errorf("%s was not called at the internal upstream", path)
		}
	}
	stored, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID)
	if !ok || stored.Issuer != externalTestIssuer || stored.ExternalOrigin != externalTestOrigin || stored.ClientID != externalTestClientID {
		t.Fatalf("stored connection: %+v", stored)
	}

	// MCP calls go to the upstream with the user's token.
	if rec := f.mcp(t, userID); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-1"`) {
		t.Fatalf("proxied request: %d %s", rec.Code, rec.Body.String())
	}

	// Refresh needs no browser and no access to the LAN address.
	f.expireToken(t, userID, time.Now().Add(time.Minute))
	if rec := f.mcp(t, userID); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-2"`) {
		t.Fatalf("request after refresh: %d %s", rec.Code, rec.Body.String())
	}

	// Disconnect revokes at the upstream, as the same client.
	if rec := browserRequest(f.server, http.MethodPost, upstreamOAuthDisconnectPath, cookies, url.Values{"route_id": {"secrets"}}); !strings.Contains(rec.Header().Get("Location"), "status=disconnected") {
		t.Fatalf("disconnect: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	f.service.mu.Lock()
	defer f.service.mu.Unlock()
	if len(f.service.tokenCalls) != 2 || len(f.service.revokeCalls) != 1 {
		t.Fatalf("expected code exchange, refresh and one revocation, got %d token and %d revocation calls", len(f.service.tokenCalls), len(f.service.revokeCalls))
	}
	for _, call := range append(append([]externalClientCall{}, f.service.tokenCalls...), f.service.revokeCalls...) {
		if !call.HasBasic || call.BasicUser != externalTestClientID || call.BasicPass != externalTestSecret || call.Form.Get("client_secret") != "" {
			t.Errorf("%s was not called with HTTP Basic client authentication", call.Path)
		}
	}
	for _, call := range f.service.tokenCalls {
		if call.Form.Get("resource") != externalTestResource {
			t.Errorf("token request names resource %q", call.Form.Get("resource"))
		}
	}
	if f.service.revokeCalls[0].Form.Get("token") != "rt-2" {
		t.Errorf("revoked %q, expected the current refresh token", f.service.revokeCalls[0].Form.Get("token"))
	}
	// Every call arrived under the internal address; the external one
	// does not resolve.
	internalHost := strings.TrimPrefix(f.service.server.URL, "http://")
	for host := range f.service.hosts {
		if host != internalHost {
			t.Errorf("the upstream was called with Host %q", host)
		}
	}
	if strings.Contains(logs.String(), externalTestSecret) {
		t.Fatalf("the client secret is in the log:\n%s", logs.String())
	}
}

func TestExternalOriginClientSecretPost(t *testing.T) {
	f := newExternalFixtureWith(t, func(route *config.Route) {
		route.UpstreamOAuth.TokenEndpointAuthMethod = config.UpstreamOAuthAuthPost
	})
	f.service.set(func() { f.service.authMethod = config.UpstreamOAuthAuthPost })
	_, cookies := f.connect(t, "user@example.com")
	browserRequest(f.server, http.MethodPost, upstreamOAuthDisconnectPath, cookies, url.Values{"route_id": {"secrets"}})

	f.service.mu.Lock()
	defer f.service.mu.Unlock()
	if len(f.service.tokenCalls) != 1 || len(f.service.revokeCalls) != 1 {
		t.Fatalf("got %d token and %d revocation calls", len(f.service.tokenCalls), len(f.service.revokeCalls))
	}
	for _, call := range []externalClientCall{f.service.tokenCalls[0], f.service.revokeCalls[0]} {
		if call.HasBasic || call.Form.Get("client_secret") != externalTestSecret || call.Form.Get("client_id") != externalTestClientID {
			t.Errorf("%s was not called with the secret in the form", call.Path)
		}
	}
}

func TestExternalOriginDiscoveryAcceptsOnlyTheExternalOrigin(t *testing.T) {
	f := newExternalFixture(t)
	internal := f.service.server.URL
	cases := []struct {
		name     string
		resource func(map[string]any)
		server   func(map[string]any)
		want     string // part of the error, "" = accepted
	}{
		{name: "as announced"},
		{name: "resource is a path prefix", resource: func(doc map[string]any) { doc["resource"] = externalTestOrigin + "/api" }},
		{name: "resource is the origin", resource: func(doc map[string]any) { doc["resource"] = externalTestOrigin }},
		{name: "resource on the default port", resource: func(doc map[string]any) { doc["resource"] = "https://dienst.lan.example:443/api/mcp" }, want: "another resource"},
		{name: "resource with another path", resource: func(doc map[string]any) { doc["resource"] = externalTestOrigin + "/api/other" }, want: "another resource"},
		{name: "resource is no segment prefix", resource: func(doc map[string]any) { doc["resource"] = externalTestOrigin + "/api/mc" }, want: "another resource"},
		{name: "resource below the MCP path", resource: func(doc map[string]any) { doc["resource"] = externalTestResource + "/sub" }, want: "another resource"},
		{name: "resource at the internal origin", resource: func(doc map[string]any) { doc["resource"] = internal + "/api/mcp" }, want: "another resource"},
		{name: "resource with http", resource: func(doc map[string]any) { doc["resource"] = "http://dienst.lan.example:8443/api/mcp" }, want: "another resource"},
		{name: "issuer on another port", resource: func(doc map[string]any) {
			doc["authorization_servers"] = []string{"https://dienst.lan.example:9443/api/v1/oauth"}
		}, want: "only " + externalTestOrigin + " is accepted"},
		{name: "issuer with http", resource: func(doc map[string]any) {
			doc["authorization_servers"] = []string{"http://dienst.lan.example:8443/api/v1/oauth"}
		}, want: "only " + externalTestOrigin + " is accepted"},
		{name: "issuer on a third private host", resource: func(doc map[string]any) { doc["authorization_servers"] = []string{"https://10.0.0.5/api/v1/oauth"} }, want: "only " + externalTestOrigin + " is accepted"},
		{name: "public foreign issuer", resource: func(doc map[string]any) { doc["authorization_servers"] = []string{"https://auth.example.org"} }, want: "only " + externalTestOrigin + " is accepted"},
		{name: "issuer at the internal origin", resource: func(doc map[string]any) { doc["authorization_servers"] = []string{internal + "/api/v1/oauth"} }, want: "internal upstream address"},
		{name: "issuer differs by a slash", server: func(doc map[string]any) { doc["issuer"] = externalTestIssuer + "/" }, want: "names issuer"},
		{name: "issuer differs by case", server: func(doc map[string]any) { doc["issuer"] = "https://Dienst.lan.example:8443/api/v1/oauth" }, want: "names issuer"},
		{name: "authorization endpoint at the internal origin", server: func(doc map[string]any) { doc["authorization_endpoint"] = internal + "/api/v1/oauth/authorize" }, want: "authorization endpoint at the route's internal upstream address"},
		{name: "token endpoint at the internal origin", server: func(doc map[string]any) { doc["token_endpoint"] = internal + "/api/v1/oauth/token" }, want: "token endpoint at the route's internal upstream address"},
		{name: "token endpoint at a public third party", server: func(doc map[string]any) { doc["token_endpoint"] = "https://auth.example.org/token" }, want: "only " + externalTestOrigin + " is accepted"},
		{name: "authorization endpoint on another port", server: func(doc map[string]any) {
			doc["authorization_endpoint"] = "https://dienst.lan.example/api/v1/oauth/authorize"
		}, want: "only " + externalTestOrigin + " is accepted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.service.set(func() { f.service.resourceDoc, f.service.serverDoc = tc.resource, tc.server })
			f.server.upstreamOAuth.forgetMetadata("secrets")
			metadata, err := f.server.upstreamOAuth.discover(context.Background(), f.route(t))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("discovery failed: %v", err)
				}
				if metadata.Issuer != externalTestIssuer || metadata.TokenEndpoint != externalTestIssuer+"/token" || !metadata.ExactIssuer {
					t.Fatalf("unexpected metadata: %+v", metadata)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected an error with %q, got %v", tc.want, err)
			}
		})
	}
}

func TestExternalOriginResourceIsSentAsAnnounced(t *testing.T) {
	f := newExternalFixture(t)
	announced := externalTestOrigin + "/api"
	f.service.set(func() { f.service.resourceDoc = func(doc map[string]any) { doc["resource"] = announced } })
	_, cookies := loginTestUser(t, f.server, "user@example.com")
	_, authorize := f.startConnect(t, cookies)
	if authorize == nil || authorize.Query().Get("resource") != announced {
		t.Fatalf("authorization request: %v", authorize)
	}
	f.callback(cookies, url.Values{"code": {f.service.approve(authorize)}, "state": {authorize.Query().Get("state")}, "iss": {externalTestIssuer}})
	f.service.mu.Lock()
	defer f.service.mu.Unlock()
	if len(f.service.tokenCalls) != 1 || f.service.tokenCalls[0].Form.Get("resource") != announced {
		t.Fatalf("token request: %+v", f.service.tokenCalls)
	}
}

func TestExternalOriginIgnoresForeignOptionalEndpointsAndChallenges(t *testing.T) {
	f := newExternalFixture(t)
	f.service.set(func() {
		f.service.serverDoc = func(doc map[string]any) {
			doc["revocation_endpoint"] = "https://auth.example.org/revoke"
			doc["registration_endpoint"] = f.service.server.URL + "/register"
		}
		// A challenge that points somewhere else is not followed.
		f.service.challenge = "https://10.0.0.5/.well-known/oauth-protected-resource/api/mcp"
	})
	metadata, err := f.server.upstreamOAuth.discover(context.Background(), f.route(t))
	if err != nil {
		t.Fatalf("discovery failed: %v", err)
	}
	if metadata.RevocationEndpoint != "" || metadata.RegistrationEndpoint != "" {
		t.Fatalf("endpoints outside the external origin were accepted: %+v", metadata)
	}
}

func TestExternalOriginCallbackIssuerIsComparedExactly(t *testing.T) {
	f := newExternalFixture(t)
	userID, cookies := loginTestUser(t, f.server, "user@example.com")
	for name, iss := range map[string][]string{
		"another issuer":      {"https://evil.example"},
		"missing":             nil,
		"with trailing slash": {externalTestIssuer + "/"},
		"the origin only":     {externalTestOrigin},
	} {
		_, authorize := f.startConnect(t, cookies)
		if authorize == nil {
			t.Fatalf("%s: connect failed", name)
		}
		values := url.Values{"code": {f.service.approve(authorize)}, "state": {authorize.Query().Get("state")}}
		if iss != nil {
			values["iss"] = iss
		}
		if location := f.callback(cookies, values); !strings.Contains(location, "status=failed") {
			t.Errorf("%s: location=%q", name, location)
		}
		if _, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID); ok {
			t.Fatalf("%s: the user got connected", name)
		}
	}
	if f.service.count("/api/v1/oauth/token") != 0 {
		t.Fatalf("a code was exchanged although the issuer did not match")
	}

	// A server that does not announce iss may leave it out; a wrong one is
	// refused all the same.
	f.service.set(func() {
		f.service.serverDoc = func(doc map[string]any) { delete(doc, "authorization_response_iss_parameter_supported") }
	})
	f.server.upstreamOAuth.forgetMetadata("secrets")
	_, authorize := f.startConnect(t, cookies)
	if location := f.callback(cookies, url.Values{"code": {f.service.approve(authorize)}, "state": {authorize.Query().Get("state")}, "iss": {"https://evil.example"}}); !strings.Contains(location, "status=failed") {
		t.Fatalf("wrong iss without announcement: location=%q", location)
	}
	_, authorize = f.startConnect(t, cookies)
	if location := f.callback(cookies, url.Values{"code": {f.service.approve(authorize)}, "state": {authorize.Query().Get("state")}}); !strings.Contains(location, "status=connected") {
		t.Fatalf("no iss without announcement: location=%q", location)
	}
}

func TestExternalOriginMissingClientSecretNeverFallsBackToPublicClient(t *testing.T) {
	logs := captureLog(t)
	f := newExternalFixture(t)
	userID, cookies := f.connect(t, "user@example.com")
	calls := f.service.count("/api/v1/oauth/token")

	f.writeSecrets(t, "OTHER_KEY='x'\n")

	// Connecting is refused before the browser is sent anywhere.
	rec, authorize := f.startConnect(t, cookies)
	if authorize != nil || !strings.Contains(rec.Header().Get("Location"), "status=unavailable") {
		t.Fatalf("connect without the secret: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(logs.String(), externalTestSecretKey) {
		t.Errorf("the log does not name the missing key:\n%s", logs.String())
	}

	// A callback of an authorization that started earlier is refused too.
	// (State is gone with the failed attempt above; start one with the
	// secret present, then remove it.)
	f.writeSecrets(t, externalTestSecretKey+"='"+externalTestSecret+"'\n")
	_, authorize = f.startConnect(t, cookies)
	f.writeSecrets(t, "OTHER_KEY='x'\n")
	if location := f.callback(cookies, url.Values{"code": {f.service.approve(authorize)}, "state": {authorize.Query().Get("state")}, "iss": {externalTestIssuer}}); !strings.Contains(location, "status=failed") {
		t.Fatalf("callback without the secret: location=%q", location)
	}

	// Refresh: no call without the secret. An expired token is not used.
	f.expireToken(t, userID, time.Now().Add(-time.Minute))
	if rec := f.mcp(t, userID); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_token_unavailable") {
		t.Fatalf("request with expired token and no secret: %d %s", rec.Code, rec.Body.String())
	}
	// The health check says what is wrong.
	if result := f.server.checkRoute(context.Background(), "secrets"); result.Status != healthStatusError || !strings.Contains(result.Error, externalTestSecretKey) {
		t.Fatalf("health without the secret: %+v", result)
	}
	// Disconnect deletes the tokens and does not call the upstream.
	browserRequest(f.server, http.MethodPost, upstreamOAuthDisconnectPath, cookies, url.Values{"route_id": {"secrets"}})
	if _, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID); ok {
		t.Fatalf("disconnect kept the tokens")
	}
	if got := f.service.count("/api/v1/oauth/token"); got != calls {
		t.Fatalf("the token endpoint was called %d times without the secret", got-calls)
	}
	if f.service.count("/api/v1/oauth/revoke") != 0 {
		t.Fatalf("the revocation endpoint was called without the secret")
	}

	// The same holds without any route secrets file.
	f.server.routeSecrets = nil
	if _, _, err := f.server.upstreamOAuth.configuredClient(f.route(t), externalTestIssuer); err == nil {
		t.Fatalf("a confidential client without a secrets file must be an error")
	}
}

func TestExternalOriginCallsBypassTheForwardProxy(t *testing.T) {
	f := newExternalFixture(t)
	var proxied sync.Map
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Store(r.Method+" "+r.RequestURI, true)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	// As if HTTPS_PROXY and HTTP_PROXY were set for every address.
	f.server.upstreamOAuth.httpClient.Transport.(*upstreamOAuthTransport).proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }

	_, cookies := f.connect(t, "user@example.com")
	browserRequest(f.server, http.MethodPost, upstreamOAuthDisconnectPath, cookies, url.Values{"route_id": {"secrets"}})
	proxied.Range(func(key, _ any) bool {
		t.Errorf("a call went to the forward proxy: %v", key)
		return true
	})
	if f.service.count("/api/v1/oauth/token") != 1 || f.service.count("/api/v1/oauth/revoke") != 1 {
		t.Fatalf("token and revocation calls did not arrive at the upstream")
	}
}

func TestExternalOriginTransportReachesOnlyTheUpstream(t *testing.T) {
	var seen sync.Map
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.URL.RequestURI(), true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	defer upstream.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("another internal server was called: %s", r.URL)
	}))
	defer other.Close()

	route := externalTestRoute(upstream.URL)
	if err := config.NormalizeRoute(&route); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: newUpstreamOAuthTransport()}
	get := func(target string) error {
		req, _ := http.NewRequestWithContext(forRoute(context.Background(), route), http.MethodGet, target, nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	// Exactly the external origin is mapped, path and query are kept.
	for _, target := range []string{externalTestOrigin + "/a/b?x=1&y=2", "HTTPS://Dienst.LAN.example:8443/case", upstream.URL + "/direct"} {
		if err := get(target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	for _, path := range []string{"/a/b?x=1&y=2", "/case", "/direct"} {
		if _, ok := seen.Load(path); !ok {
			t.Errorf("%s did not arrive at the upstream", path)
		}
	}
	upstreamURL, _ := url.Parse(upstream.URL)
	for name, target := range map[string]string{
		"external host, other port":       "https://dienst.lan.example:9443/x",
		"external host, default port":     "https://dienst.lan.example/x",
		"external host with http":         "http://dienst.lan.example:8443/x",
		"subdomain of the external host":  "https://a.dienst.lan.example:8443/x",
		"another internal server":         other.URL + "/x",
		"upstream host, other port":       "http://" + upstreamURL.Hostname() + ":1/x",
		"public host":                     "https://auth.example.org/x",
		"external origin as userinfo":     "https://dienst.lan.example:8443@" + strings.TrimPrefix(other.URL, "http://") + "/x",
		"external origin as path element": other.URL + "/https://dienst.lan.example:8443/x",
	} {
		if err := get(target); err == nil || !strings.Contains(err.Error(), "only talks to its own upstream") {
			t.Errorf("%s: expected a refusal, got %v", name, err)
		}
	}

	// A route whose external origin does not parse reaches nothing.
	route.UpstreamOAuth.ExternalOrigin = "::broken"
	if err := get(upstream.URL + "/direct"); err == nil {
		t.Errorf("a route with a broken external origin still made calls")
	}
}

func TestExternalOriginChangeDropsCacheAndTokens(t *testing.T) {
	f := newExternalFixture(t)
	userID, _ := f.connect(t, "user@example.com")
	route := f.route(t)
	fetched := f.service.count("/.well-known/oauth-authorization-server/api/v1/oauth")
	if _, err := f.server.upstreamOAuth.discover(context.Background(), route); err != nil || f.service.count("/.well-known/oauth-authorization-server/api/v1/oauth") != fetched {
		t.Fatalf("metadata of an unchanged route is cached: err=%v", err)
	}

	changed := route
	oauth := *route.UpstreamOAuth
	oauth.ExternalOrigin = "https://dienst.lan.example:9443"
	changed.UpstreamOAuth = &oauth
	// The cache entry of the old origin is not used: discovery runs again,
	// and fails, since the service still names the old origin.
	if _, err := f.server.upstreamOAuth.discover(context.Background(), changed); err == nil {
		t.Fatalf("metadata found for the old external origin was used for the new one")
	}
	if f.service.count("/.well-known/oauth-protected-resource/api/mcp") < 2 {
		t.Fatalf("discovery did not run again after the change")
	}
	if f.server.upstreamOAuth.connected(changed, &auth.Identity{UserID: userID}) {
		t.Fatalf("the connection survived a change of the external origin")
	}
	if _, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID); ok {
		t.Fatalf("the tokens survived a change of the external origin")
	}
}

func TestExternalOriginLANHint(t *testing.T) {
	f := newExternalFixture(t)
	userID, cookies := loginTestUser(t, f.server, "user@example.com")

	rec := f.mcp(t, userID)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	description, _ := body["error_description"].(string)
	if rec.Code != http.StatusForbidden || body["error"] != "upstream_authorization_required" || body["connect_lan_only"] != true || !strings.Contains(description, "LAN/VPN") {
		t.Fatalf("upstream_authorization_required: %d %s", rec.Code, rec.Body.String())
	}

	page := browserRequest(f.server, http.MethodGet, upstreamOAuthConnectionsPath, cookies, nil)
	if !strings.Contains(page.Body.String(), "Verbinden nur im LAN/VPN moeglich") || !strings.Contains(page.Body.String(), "dienst.lan.example:8443") {
		t.Fatalf("the connections page lacks the hint or the sign-in address: %s", page.Body.String())
	}
	if strings.Contains(page.Body.String(), strings.TrimPrefix(f.service.server.URL, "http://")) {
		t.Fatalf("the connections page shows the internal address")
	}

	token, _, err := f.server.authManager.CreatePersonalAccessToken(userID, "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	list := accountRoutesRequest(f.server, token, nil, "")
	var routes struct {
		Routes []struct {
			UpstreamOAuth map[string]any `json:"upstream_oauth"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &routes); err != nil || len(routes.Routes) != 1 {
		t.Fatalf("/account/routes: %v %s", err, list.Body.String())
	}
	hint, _ := routes.Routes[0].UpstreamOAuth["connect_hint"].(string)
	if routes.Routes[0].UpstreamOAuth["connect_lan_only"] != true || !strings.Contains(hint, "LAN/VPN") {
		t.Fatalf("/account/routes lacks the hint: %s", list.Body.String())
	}
	if strings.Contains(list.Body.String(), externalTestSecretKey) || strings.Contains(list.Body.String(), externalTestSecret) {
		t.Fatalf("/account/routes names the client secret or its key")
	}
}

// Routes without an external origin answer exactly as before.
func TestRoutesWithoutExternalOriginShowNoLANHint(t *testing.T) {
	server, _ := newOAuthTestServer(t)
	userID, cookies := loginTestUser(t, server, "user@example.com")

	rec := mcpRequestAs(t, server, userID)
	want := `{"connect_url":"https://mcp.example.com/account/connections?route=notion","error":"upstream_authorization_required","error_description":"this MCP server needs your own account at the upstream service; open https://mcp.example.com/account/connections?route=notion in a browser, connect it and try again"}`
	if got := strings.TrimSpace(rec.Body.String()); got != want {
		t.Fatalf("upstream_authorization_required changed:\n got %s\nwant %s", got, want)
	}
	if page := browserRequest(server, http.MethodGet, upstreamOAuthConnectionsPath, cookies, nil); strings.Contains(page.Body.String(), "LAN/VPN") {
		t.Fatalf("the connections page shows the LAN hint for an ordinary route")
	}
	token, _, _ := server.authManager.CreatePersonalAccessToken(userID, "test", time.Hour)
	if list := accountRoutesRequest(server, token, nil, ""); strings.Contains(list.Body.String(), "connect_lan_only") || strings.Contains(list.Body.String(), "connect_hint") {
		t.Fatalf("/account/routes shows the LAN hint for an ordinary route: %s", list.Body.String())
	}
}

// A confidential client works without an external origin as well, and a
// client_id without secret key stays the public client it always was.
func TestUpstreamOAuthConfidentialClientWithoutExternalOrigin(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	route, _ := server.routeByID("notion")

	metadata, err := server.upstreamOAuth.discover(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	oauth := *route.UpstreamOAuth
	oauth.ClientID = "by-hand"
	route.UpstreamOAuth = &oauth
	client, err := server.upstreamOAuth.client(context.Background(), route, metadata)
	if err != nil || client.AuthMethod != "none" || client.ClientSecret != "" || client.ClientID != "by-hand" || client.Issuer != upstream.server.URL {
		t.Fatalf("a client_id without secret key must stay a public client: %+v %v", client, err)
	}

	path := filepath.Join(t.TempDir(), "gateway-routes.env")
	if err := os.WriteFile(path, []byte("NOTION_OAUTH='"+externalTestSecret+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server.routeSecrets = secretsfile.Open(path)
	oauth.ClientSecretKey = "NOTION_OAUTH"
	client, err = server.upstreamOAuth.client(context.Background(), route, metadata)
	if err != nil || client.AuthMethod != config.UpstreamOAuthAuthBasic || client.ClientSecret != externalTestSecret {
		t.Fatalf("confidential client: %+v %v", client.AuthMethod, err)
	}
	if upstream.registrations != 0 {
		t.Fatalf("a configured client must not register dynamically")
	}
}

func TestAdminRouteSaveExternalOrigin(t *testing.T) {
	f := newExternalFixture(t)
	userID, _ := f.connect(t, "user@example.com")
	cookies := adminTestSession(t, f.server)
	form := func() url.Values {
		return url.Values{
			"original_id":                      {"secrets"},
			"id":                               {"secrets"},
			"display_name":                     {"Secrets"},
			"transport":                        {"http"},
			"path_prefix":                      {"/secrets"},
			"upstream":                         {f.service.server.URL},
			"upstream_mcp_path":                {"/api/mcp"},
			"upstream_oauth_enabled":           {"on"},
			"upstream_oauth_client_id":         {externalTestClientID},
			"upstream_oauth_client_secret_key": {externalTestSecretKey},
			"upstream_oauth_token_endpoint_auth_method": {"client_secret_post"},
			"upstream_oauth_external_origin":            {"HTTPS://Dienst.lan.example:8443"},
		}
	}
	if rec := postAdminRouteSave(t, f.server, cookies, form()); rec.Code != http.StatusFound {
		t.Fatalf("save route: %d %s", rec.Code, rec.Body.String())
	}
	saved := f.route(t)
	if saved.UpstreamOAuth.ExternalOrigin != externalTestOrigin || saved.UpstreamOAuth.TokenEndpointAuthMethod != "client_secret_post" || saved.UpstreamOAuth.ClientSecretKey != externalTestSecretKey {
		t.Fatalf("fields were not saved: %+v", saved.UpstreamOAuth)
	}
	if _, ok := f.server.upstreamOAuth.userToken(saved, userID); !ok {
		t.Fatalf("saving the unchanged external origin dropped the connection")
	}
	persisted, err := os.ReadFile(f.server.cfg.RoutesPath)
	if err != nil || !strings.Contains(string(persisted), "external_origin: "+externalTestOrigin) || strings.Contains(string(persisted), externalTestSecret) {
		t.Fatalf("routes file: %v\n%s", err, persisted)
	}

	// The admin page shows the key and its state, never the value.
	page := browserRequest(f.server, http.MethodGet, "/admin?route=secrets", cookies, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), externalTestSecretKey+" ist in der Secrets-Datei vorhanden") || !strings.Contains(page.Body.String(), `value="`+externalTestOrigin+`"`) {
		t.Fatalf("the admin page lacks the new fields: %d", page.Code)
	}
	if strings.Contains(page.Body.String(), externalTestSecret) {
		t.Fatalf("the admin page shows the client secret")
	}

	for name, change := range map[string]func(url.Values){
		"base path":                 func(v url.Values) { v.Set("upstream", f.service.server.URL+"/base") },
		"http":                      func(v url.Values) { v.Set("upstream_oauth_external_origin", "http://dienst.lan.example:8443") },
		"path":                      func(v url.Values) { v.Set("upstream_oauth_external_origin", externalTestOrigin+"/api") },
		"same as upstream":          func(v url.Values) { v.Set("upstream", "https://dienst.lan.example:8443") },
		"secret key without client": func(v url.Values) { v.Set("upstream_oauth_client_id", "") },
		"method without secret key": func(v url.Values) { v.Set("upstream_oauth_client_secret_key", "") },
	} {
		values := form()
		change(values)
		if rec := postAdminRouteSave(t, f.server, cookies, values); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", name, rec.Code)
		}
	}

	// Another external origin ends every connection, so the save asks first.
	values := form()
	values.Set("upstream_oauth_external_origin", "https://dienst.lan.example:9443")
	if rec := postAdminRouteSave(t, f.server, cookies, values); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 without the confirmation, got %d", rec.Code)
	}
	if !f.server.upstreamOAuth.connected(f.route(t), &auth.Identity{UserID: userID}) {
		t.Fatalf("the connection was dropped without the confirmation")
	}
	values.Set("confirm_disconnect_users", "1")
	if rec := postAdminRouteSave(t, f.server, cookies, values); rec.Code != http.StatusFound {
		t.Fatalf("save route with another origin: %d %s", rec.Code, rec.Body.String())
	}
	if f.server.upstreamOAuth.connected(f.route(t), &auth.Identity{UserID: userID}) {
		t.Fatalf("the connection survived a change of the external origin")
	}
}

// A wrong secret in the route secrets file (typing error, or the service
// rotated it first) is a configuration error. It must not cost the users
// their connections, which they could only renew from the LAN or VPN.
func TestExternalOriginWrongClientSecretKeepsConnections(t *testing.T) {
	logs := captureLog(t)
	f := newExternalFixture(t)
	userID, _ := f.connect(t, "user@example.com")
	const wrong = "wrong-secret-do-not-log"
	f.writeSecrets(t, externalTestSecretKey+"='"+wrong+"'\n")

	// Within the refresh margin the still valid token keeps working.
	f.expireToken(t, userID, time.Now().Add(time.Minute))
	if rec := f.mcp(t, userID); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-1"`) {
		t.Fatalf("request with a valid token and a wrong secret: %d %s", rec.Code, rec.Body.String())
	}
	// Once it is expired the request fails, but not as "connect again".
	f.expireToken(t, userID, time.Now().Add(-time.Minute))
	if rec := f.mcp(t, userID); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_token_unavailable") {
		t.Fatalf("request with an expired token and a wrong secret: %d %s", rec.Code, rec.Body.String())
	}
	stored, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID)
	if !ok || stored.RefreshToken != "rt-1" {
		t.Fatalf("a wrong client secret ended the user's connection: %+v", stored)
	}
	if !strings.Contains(logs.String(), "invalid_client") || strings.Contains(logs.String(), wrong) {
		t.Fatalf("the log must name invalid_client and never the secret:\n%s", logs.String())
	}

	// With the right secret back the same connection refreshes again.
	f.writeSecrets(t, externalTestSecretKey+"='"+externalTestSecret+"'\n")
	if rec := f.mcp(t, userID); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"at-2"`) {
		t.Fatalf("request after the secret was corrected: %d %s", rec.Code, rec.Body.String())
	}

	// A grant the service ended is still gone, also for a confidential client.
	f.service.set(func() { f.service.failRefresh = "invalid_grant" })
	f.expireToken(t, userID, time.Now().Add(-time.Minute))
	if rec := f.mcp(t, userID); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "upstream_authorization_required") {
		t.Fatalf("request after the grant ended: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID); ok {
		t.Fatalf("an ended grant kept the connection")
	}
}

// The tokens of another client_id are useless, with or without a secret.
func TestExternalOriginChangedClientIDEndsConnections(t *testing.T) {
	f := newExternalFixture(t)
	userID, _ := f.connect(t, "user@example.com")
	route := f.route(t)
	oauth := *route.UpstreamOAuth
	oauth.ClientID = "another-client"
	route.UpstreamOAuth = &oauth
	f.expireToken(t, userID, time.Now().Add(-time.Minute))
	if _, err := f.server.upstreamOAuth.accessToken(context.Background(), route, &auth.Identity{UserID: userID}); err != errUpstreamOAuthNotConnected {
		t.Fatalf("expected the connection to end, got %v", err)
	}
	if _, ok := f.server.authManager.RouteUserUpstreamOAuth("secrets", userID); ok {
		t.Fatalf("tokens of another client were kept")
	}
}
