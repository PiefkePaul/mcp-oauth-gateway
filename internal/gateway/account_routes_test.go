package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

const accountRoutesTestSecret = "Bearer upstream-secret-value"

// accountRoutesTestServer has one route of every kind of access. The fake
// upstream answers every health check with 401.
func accountRoutesTestServer(t *testing.T) *Server {
	t.Helper()
	backend := httptest.NewServer(unauthorizedUpstream())
	t.Cleanup(backend.Close)
	routes := []config.Route{
		{ID: "open", DisplayName: "Open", PathPrefix: "/open", Upstream: backend.URL, Notes: "fuer alle"},
		{ID: "hidden", DisplayName: "Hidden", PathPrefix: "/hidden", Upstream: backend.URL,
			ForwardHeaders: map[string]string{"Authorization": accountRoutesTestSecret},
			Access:         config.RouteAccess{Visibility: "private", Mode: "public"}},
		{ID: "team", DisplayName: "Team", PathPrefix: "/team", Upstream: backend.URL,
			Access: config.RouteAccess{Visibility: "private", Mode: "restricted", AllowedUsers: []string{"member@example.com"}}},
		{ID: "ops", DisplayName: "Ops", PathPrefix: "/ops", Upstream: backend.URL,
			Access: config.RouteAccess{Visibility: "private", Mode: "admin"}},
		{ID: "banned", DisplayName: "Banned", PathPrefix: "/banned", Upstream: backend.URL,
			Access: config.RouteAccess{Visibility: "public", Mode: "public", DeniedUsers: []string{"member@example.com", "admin@example.com"}}},
	}
	server := newAdminSaveTestServer(t, routes)
	if err := server.authManager.SetRouteUpstreamBearer("hidden", "upstream-bearer-value"); err != nil {
		t.Fatalf("set upstream bearer: %v", err)
	}
	return server
}

type accountRoutesTestList struct {
	ETag   string `json:"etag"`
	Routes []struct {
		ID            string         `json:"id"`
		PathPrefix    string         `json:"path_prefix"`
		Visibility    string         `json:"visibility"`
		MCPURL        string         `json:"mcp_url"`
		Description   string         `json:"description"`
		Upstream      string         `json:"upstream"`
		Health        map[string]any `json:"health"`
		UpstreamOAuth *struct {
			Connected  bool   `json:"connected"`
			ConnectURL string `json:"connect_url"`
		} `json:"upstream_oauth"`
	} `json:"routes"`
}

func accountRoutesRequest(server *Server, bearer string, cookies []*http.Cookie, ifNoneMatch string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/account/routes", nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func decodeAccountRoutes(t *testing.T, rec *httptest.ResponseRecorder) (accountRoutesTestList, []string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var list accountRoutesTestList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode route list: %v", err)
	}
	ids := make([]string, 0, len(list.Routes))
	for _, route := range list.Routes {
		ids = append(ids, route.ID)
	}
	return list, ids
}

func personalTokenFor(t *testing.T, server *Server, email string, admin bool) string {
	t.Helper()
	user, err := server.authManager.CreateUser(email, "super-secret-password", admin)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	token, _, err := server.authManager.CreatePersonalAccessToken(user.ID, "test", time.Hour)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	return token
}

var authorizeRedirectCode = regexp.MustCompile(`[?&](?:amp;)?code=([A-Za-z0-9_\-]+)`)

// oauthAccessTokenFor runs the real authorization code flow for a public
// client and returns an access token bound to resource.
func oauthAccessTokenFor(t *testing.T, server *Server, cookies []*http.Cookie, resource string) string {
	t.Helper()
	const redirectURI = "https://client.example.com/callback"
	registration := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/register",
		strings.NewReader(`{"client_name":"Test","redirect_uris":["`+redirectURI+`"],"token_endpoint_auth_method":"none"}`))
	registration.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, registration)
	var client struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &client); err != nil || client.ClientID == "" {
		t.Fatalf("register client: %d %s", rec.Code, rec.Body.String())
	}

	const verifier = "account-routes-test-verifier-0123456789-abcdefghij"
	challenge := sha256.Sum256([]byte(verifier))
	rec = browserRequest(server, http.MethodPost, "/authorize", cookies, url.Values{
		"client_id":             {client.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"state":                 {"state"},
		"scope":                 {"mcp"},
		"resource":              {resource},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"action":                {"approve"},
	})
	match := authorizeRedirectCode.FindStringSubmatch(html.UnescapeString(rec.Body.String()))
	if match == nil {
		t.Fatalf("authorize: %d %s", rec.Code, rec.Body.String())
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {match[1]},
		"redirect_uri":  {redirectURI},
		"client_id":     {client.ClientID},
		"code_verifier": {verifier},
		"resource":      {resource},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, tokenReq)
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokens); err != nil || tokens.AccessToken == "" {
		t.Fatalf("token exchange: %d %s", rec.Code, rec.Body.String())
	}
	return tokens.AccessToken
}

func TestAccountRoutesRequireAuthentication(t *testing.T) {
	server := accountRoutesTestServer(t)

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"anonymous":     accountRoutesRequest(server, "", nil, ""),
		"unknown token": accountRoutesRequest(server, "mgw_not-a-token", nil, ""),
	} {
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", name, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") != `Bearer realm="mcp-oauth-gateway"` {
			t.Fatalf("%s: expected a bearer challenge, got %q", name, rec.Header().Get("WWW-Authenticate"))
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("ETag") != "" {
			t.Fatalf("%s: a refusal must not be cacheable: %v", name, rec.Header())
		}
		for _, id := range []string{"hidden", "team", "ops", "open"} {
			if strings.Contains(rec.Body.String(), id) {
				t.Fatalf("%s: a refusal must not name routes: %s", name, rec.Body.String())
			}
		}
	}

	// Not a bearer scheme at all.
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/account/routes", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a non-bearer header, got %d", rec.Code)
	}

	post := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/account/routes", nil)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, post)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", rec.Code)
	}
}

func TestAccountRoutesBadBearerDoesNotFallBackToTheSession(t *testing.T) {
	server := accountRoutesTestServer(t)
	_, cookies := loginTestUser(t, server, "member@example.com")

	if rec := accountRoutesRequest(server, "mgw_not-a-token", cookies, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a bad token must be refused even with a valid session, got %d", rec.Code)
	}
}

func TestAccountRoutesListWhatTheCallerMayUse(t *testing.T) {
	server := accountRoutesTestServer(t)
	member := personalTokenFor(t, server, "member@example.com", false)
	guest := personalTokenFor(t, server, "guest@example.com", false)
	admin := personalTokenFor(t, server, "admin@example.com", true)

	cases := []struct {
		name  string
		token string
		want  string
	}{
		// "banned" denies member and admin by name; a deny beats admin.
		{"member", member, "open,hidden,team"},
		{"guest", guest, "open,hidden,banned"},
		{"admin", admin, "open,hidden,team,ops"},
	}
	for _, tc := range cases {
		list, ids := decodeAccountRoutes(t, accountRoutesRequest(server, tc.token, nil, ""))
		if got := strings.Join(ids, ","); got != tc.want {
			t.Fatalf("%s: expected routes %s, got %s", tc.name, tc.want, got)
		}
		for _, route := range list.Routes {
			if route.Upstream != "" {
				t.Fatalf("%s: a token must never see upstream addresses: %+v", tc.name, route)
			}
		}
	}

	list, _ := decodeAccountRoutes(t, accountRoutesRequest(server, member, nil, ""))
	hidden := list.Routes[1]
	if hidden.PathPrefix != "/hidden" || hidden.Visibility != "private" || hidden.MCPURL != "https://mcp.example.com/hidden/mcp" {
		t.Fatalf("unexpected entry for the private route: %+v", hidden)
	}
	if list.Routes[0].Description != "fuer alle" || list.Routes[0].Visibility != "public" {
		t.Fatalf("unexpected entry for the public route: %+v", list.Routes[0])
	}

	// The public catalog stays what it was: no private routes, login or not.
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/?format=json", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	for _, id := range []string{`"hidden"`, `"team"`, `"ops"`} {
		if strings.Contains(rec.Body.String(), id) {
			t.Fatalf("the public catalog must not list private routes: %s", rec.Body.String())
		}
	}
	if !strings.Contains(rec.Body.String(), `"account_routes_url":"https://mcp.example.com/account/routes"`) {
		t.Fatalf("the public catalog should point to the route list: %s", rec.Body.String())
	}
}

func TestAccountRoutesExposeNoSecretsOrErrorDetails(t *testing.T) {
	server := accountRoutesTestServer(t)
	admin := personalTokenFor(t, server, "admin@example.com", true)
	for _, route := range server.routesSnapshot() {
		server.checkRoute(context.Background(), route.ID)
	}

	rec := accountRoutesRequest(server, admin, nil, "")
	list, _ := decodeAccountRoutes(t, rec)
	if list.Routes[0].Health["status"] != healthStatusError {
		t.Fatalf("expected the health status in the list, got %+v", list.Routes[0].Health)
	}
	body := rec.Body.String()
	for _, secret := range []string{"upstream-secret-value", "upstream-bearer-value", config.ForwardHeaderSecretMarker, admin, "forward_headers", "Upstream Bearer", "127.0.0.1", "member@example.com"} {
		if strings.Contains(body, secret) {
			t.Fatalf("the route list must not contain %q: %s", secret, body)
		}
	}
	if rec.Header().Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("the list must not be stored by shared caches, got %q", rec.Header().Get("Cache-Control"))
	}
	if vary := strings.Join(rec.Header().Values("Vary"), ","); !strings.Contains(vary, "Authorization") || !strings.Contains(vary, "Cookie") {
		t.Fatalf("expected Vary on the credentials, got %q", vary)
	}
}

func TestAccountRoutesBrowserSession(t *testing.T) {
	server := accountRoutesTestServer(t)
	_, memberCookies := loginTestUser(t, server, "member@example.com")
	adminCookies := adminTestSession(t, server)

	list, ids := decodeAccountRoutes(t, accountRoutesRequest(server, "", memberCookies, ""))
	if got := strings.Join(ids, ","); got != "open,hidden,team" {
		t.Fatalf("expected the member's routes, got %s", got)
	}
	for _, route := range list.Routes {
		if route.Upstream != "" {
			t.Fatalf("a non-admin must not see upstream addresses: %+v", route)
		}
	}

	list, ids = decodeAccountRoutes(t, accountRoutesRequest(server, "", adminCookies, ""))
	if got := strings.Join(ids, ","); got != "open,hidden,team,ops" {
		t.Fatalf("expected the admin's routes, got %s", got)
	}
	if !strings.HasPrefix(list.Routes[0].Upstream, "http://127.0.0.1") {
		t.Fatalf("an admin's browser session sees upstream addresses, got %+v", list.Routes[0])
	}
}

func TestAccountRoutesResourceBoundTokenSeesOnlyItsRoute(t *testing.T) {
	server := accountRoutesTestServer(t)
	_, cookies := loginTestUser(t, server, "member@example.com")

	bound := oauthAccessTokenFor(t, server, cookies, "https://mcp.example.com/team/mcp")
	if _, ids := decodeAccountRoutes(t, accountRoutesRequest(server, bound, nil, "")); strings.Join(ids, ",") != "team" {
		t.Fatalf("a token bound to one route must list only that route, got %v", ids)
	}

	// Without the permission the token still identifies its user, but
	// opens nothing.
	route, _ := server.routeByID("team")
	route.Access.AllowedUsers = nil
	if err := server.upsertRoute("team", route); err != nil {
		t.Fatalf("save route: %v", err)
	}
	if _, ids := decodeAccountRoutes(t, accountRoutesRequest(server, bound, nil, "")); len(ids) != 0 {
		t.Fatalf("a withdrawn permission must empty the bound token's list, got %v", ids)
	}
	// Once its route is gone the token is good for nothing.
	if err := server.deleteRoute("team"); err != nil {
		t.Fatalf("delete route: %v", err)
	}
	if rec := accountRoutesRequest(server, bound, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a token whose route was deleted, got %d", rec.Code)
	}
}

func TestAccountRoutesDeletedUserIsRefused(t *testing.T) {
	server := accountRoutesTestServer(t)
	userID, cookies := loginTestUser(t, server, "member@example.com")
	personal, _, err := server.authManager.CreatePersonalAccessToken(userID, "test", time.Hour)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	bound := oauthAccessTokenFor(t, server, cookies, "https://mcp.example.com/team/mcp")
	if err := server.authManager.DeleteUser(userID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"personal token": accountRoutesRequest(server, personal, nil, ""),
		"oauth token":    accountRoutesRequest(server, bound, nil, ""),
		"session":        accountRoutesRequest(server, "", cookies, ""),
	} {
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s of a deleted user: expected 401, got %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestAccountRoutesDenyRulesByGroupAndForAdminSessions(t *testing.T) {
	server := accountRoutesTestServer(t)
	userID, cookies := loginTestUser(t, server, "guest@example.com")
	group, err := server.authManager.CreateGroup("blocked")
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if err := server.authManager.SetUserGroups(userID, []string{group.ID}); err != nil {
		t.Fatalf("set groups: %v", err)
	}
	route, _ := server.routeByID("hidden")
	route.Access.DeniedGroups = []string{"blocked"}
	if err := server.upsertRoute("hidden", route); err != nil {
		t.Fatalf("save route: %v", err)
	}
	if _, ids := decodeAccountRoutes(t, accountRoutesRequest(server, "", cookies, "")); strings.Join(ids, ",") != "open,banned" {
		t.Fatalf("a denied group must hide the route, got %v", ids)
	}

	// "banned" denies the admin by name; the browser session obeys that too.
	adminCookies := adminTestSession(t, server)
	if _, ids := decodeAccountRoutes(t, accountRoutesRequest(server, "", adminCookies, "")); strings.Join(ids, ",") != "open,hidden,team,ops" {
		t.Fatalf("a deny rule must hold for an admin session, got %v", ids)
	}
}

func TestAccountRoutesMethodsAndCrossOrigin(t *testing.T) {
	server := accountRoutesTestServer(t)
	member := personalTokenFor(t, server, "member@example.com", false)

	head := httptest.NewRequest(http.MethodHead, "https://mcp.example.com/account/routes", nil)
	head.Header.Set("Authorization", "Bearer "+member)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, head)
	etag := rec.Header().Get("ETag")
	if rec.Code != http.StatusOK || etag == "" {
		t.Fatalf("expected 200 with an ETag for HEAD, got %d", rec.Code)
	}

	// Any current representation matches "*", and so does the strong form.
	for _, validator := range []string{"*", strings.TrimPrefix(etag, "W/")} {
		if rec := accountRoutesRequest(server, member, nil, validator); rec.Code != http.StatusNotModified {
			t.Fatalf("If-None-Match %s: expected 304, got %d", validator, rec.Code)
		}
	}
	if rec := accountRoutesRequest(server, "", nil, "*"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without credentials, got %d", rec.Code)
	}

	// Other origins get no permission to read the list.
	cross := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/account/routes", nil)
	cross.Header.Set("Authorization", "Bearer "+member)
	cross.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, cross)
	for name := range rec.Header() {
		if strings.HasPrefix(strings.ToLower(name), "access-control-") {
			t.Fatalf("the route list must not send CORS headers, got %s", name)
		}
	}
	options := httptest.NewRequest(http.MethodOptions, "https://mcp.example.com/account/routes", nil)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, options)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for OPTIONS, got %d", rec.Code)
	}
}

func TestAccountRoutesEmptyList(t *testing.T) {
	server := newAdminSaveTestServer(t, nil)
	token := personalTokenFor(t, server, "member@example.com", false)

	rec := accountRoutesRequest(server, token, nil, "")
	if _, ids := decodeAccountRoutes(t, rec); len(ids) != 0 {
		t.Fatalf("expected an empty list, got %v", ids)
	}
	if !strings.Contains(rec.Body.String(), `"routes":[]`) {
		t.Fatalf("an empty list must be [], not null: %s", rec.Body.String())
	}
}

func TestAccountRoutesFollowAccessChanges(t *testing.T) {
	server := accountRoutesTestServer(t)
	member := personalTokenFor(t, server, "member@example.com", false)

	route, _ := server.routeByID("team")
	route.Access.AllowedUsers = nil
	if err := server.upsertRoute("team", route); err != nil {
		t.Fatalf("save route: %v", err)
	}
	if _, ids := decodeAccountRoutes(t, accountRoutesRequest(server, member, nil, "")); strings.Join(ids, ",") != "open,hidden" {
		t.Fatalf("a withdrawn permission must drop the route, got %v", ids)
	}
}

func TestAccountRoutesETag(t *testing.T) {
	server := accountRoutesTestServer(t)
	member := personalTokenFor(t, server, "member@example.com", false)
	guest := personalTokenFor(t, server, "guest@example.com", false)

	first := accountRoutesRequest(server, member, nil, "")
	list, _ := decodeAccountRoutes(t, first)
	etag := first.Header().Get("ETag")
	if !strings.HasPrefix(etag, `W/"`) || list.ETag != etag {
		t.Fatalf("expected the same weak ETag in header and body, got %q and %q", etag, list.ETag)
	}

	// A health check with the same outcome changes time and latency only.
	server.checkRoute(context.Background(), "open")
	time.Sleep(5 * time.Millisecond)
	server.checkRoute(context.Background(), "open")
	rec := accountRoutesRequest(server, member, nil, etag)
	if rec.Code != http.StatusOK {
		t.Fatalf("a changed health status must change the ETag, got %d", rec.Code)
	}
	etag = rec.Header().Get("ETag")
	server.checkRoute(context.Background(), "open")
	rec = accountRoutesRequest(server, member, nil, `"other", `+etag)
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 || rec.Header().Get("ETag") != etag {
		t.Fatalf("expected 304 without a body for an unchanged list, got %d %q", rec.Code, rec.Body.String())
	}

	// Somebody else's ETag does not match a different list.
	if rec := accountRoutesRequest(server, guest, nil, etag); rec.Code != http.StatusOK {
		t.Fatalf("another caller's list must not validate, got %d", rec.Code)
	}
	// A validator never replaces the login.
	if rec := accountRoutesRequest(server, "", nil, etag); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without credentials, got %d", rec.Code)
	}

	route, _ := server.routeByID("open")
	route.DisplayName = "Renamed"
	if err := server.upsertRoute("open", route); err != nil {
		t.Fatalf("save route: %v", err)
	}
	if rec := accountRoutesRequest(server, member, nil, etag); rec.Code != http.StatusOK || rec.Header().Get("ETag") == etag {
		t.Fatalf("a changed route must change the ETag, got %d", rec.Code)
	}
}

func TestAccountRoutesShowUpstreamOAuthConnection(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")
	connected, _, err := server.authManager.CreatePersonalAccessToken(userID, "test", time.Hour)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	fresh := personalTokenFor(t, server, "fresh@example.com", false)

	list, _ := decodeAccountRoutes(t, accountRoutesRequest(server, connected, nil, ""))
	if len(list.Routes) != 1 || list.Routes[0].UpstreamOAuth == nil || !list.Routes[0].UpstreamOAuth.Connected {
		t.Fatalf("expected the connected upstream account in the list: %+v", list.Routes)
	}
	list, _ = decodeAccountRoutes(t, accountRoutesRequest(server, fresh, nil, ""))
	if len(list.Routes) != 1 || list.Routes[0].UpstreamOAuth == nil || list.Routes[0].UpstreamOAuth.Connected {
		t.Fatalf("expected a missing connection for the other user: %+v", list.Routes)
	}
	if !strings.HasPrefix(list.Routes[0].UpstreamOAuth.ConnectURL, "https://mcp.example.com/account/connections?route=") {
		t.Fatalf("expected the connect URL, got %q", list.Routes[0].UpstreamOAuth.ConnectURL)
	}
}
