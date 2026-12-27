package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	ptRouteA = "https://mcp.example.com/camoufox/mcp"
	ptRouteB = "https://mcp.example.com/portainer/mcp"
	ptRouteC = "https://mcp.example.com/fax/mcp"
)

func TestPersonalTokenIsLimitedToItsRoutes(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	userID := manager.ListUsers()[0].ID

	raw, summary, err := manager.CreatePersonalAccessToken(userID, "cli", time.Hour, ptRouteA, ptRouteB)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if len(summary.Resources) != 2 {
		t.Fatalf("the summary must name both routes: %+v", summary)
	}
	for _, resource := range []string{ptRouteA, ptRouteB, ptRouteA + "/"} {
		if _, err := manager.ValidateAccessToken(raw, resource); err != nil {
			t.Fatalf("token must work on %s: %v", resource, err)
		}
	}
	for _, resource := range []string{ptRouteC, "https://mcp.example.com", "https://mcp.example.com/"} {
		if _, err := manager.ValidateAccessToken(raw, resource); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("token must not work on %s, got %v", resource, err)
		}
	}
	// The switch for old tokens does not widen a route-bound token.
	manager.cfg.RequireBoundPersonalTokens = true
	if _, err := manager.ValidateAccessToken(raw, ptRouteA); err != nil {
		t.Fatalf("a route-bound token must keep working with the switch on: %v", err)
	}
}

func TestOldGatewayWidePersonalTokenFollowsTheSwitch(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	userID := manager.ListUsers()[0].ID
	raw, _, err := manager.CreatePersonalAccessToken(userID, "old", time.Hour)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if _, err := manager.ValidateAccessToken(raw, ptRouteA); err != nil {
		t.Fatalf("an old token stays valid during the transition: %v", err)
	}
	manager.cfg.RequireBoundPersonalTokens = true
	for _, resource := range []string{ptRouteA, "https://mcp.example.com"} {
		if _, err := manager.ValidateAccessToken(raw, resource); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("an old token must be refused on %s once the switch is on, got %v", resource, err)
		}
	}
}

func postAccountForm(t *testing.T, manager *Manager, handler http.HandlerFunc, path string, session *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form.Set("csrf_token", "csrf-test-token")
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(session)
	req.AddCookie(&http.Cookie{Name: "__Host-mcp_gateway_csrf", Value: "csrf-test-token"})
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestAccountTokenFormRequiresAnAllowedRoute(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	userID := manager.ListUsers()[0].ID
	manager.SetResourceLister(func(*Identity) []ResourceOption {
		return []ResourceOption{{URL: ptRouteA, Name: "Camoufox"}, {URL: ptRouteB, Name: "Portainer"}}
	})
	session := sessionCookieFor(t, manager, "admin@example.com")

	// No route ticked.
	rec := postAccountForm(t, manager, manager.HandleAccountTokenCreate, "/account/tokens/create", session, url.Values{"name": {"x"}})
	if !strings.Contains(rec.Body.String(), "mindestens eine Route") {
		t.Fatalf("a token without a route must be refused: %d", rec.Code)
	}
	// A route the user may not use.
	rec = postAccountForm(t, manager, manager.HandleAccountTokenCreate, "/account/tokens/create", session, url.Values{"name": {"x"}, "resources": {ptRouteA, ptRouteC}})
	if !strings.Contains(rec.Body.String(), "darfst sie nicht nutzen") {
		t.Fatalf("a token for a foreign route must be refused: %d", rec.Code)
	}
	if got := len(manager.ListUserPersonalAccessTokens(userID)); got != 0 {
		t.Fatalf("no token may exist yet, got %d", got)
	}

	rec = postAccountForm(t, manager, manager.HandleAccountTokenCreate, "/account/tokens/create", session, url.Values{"name": {"x"}, "resources": {ptRouteB, ptRouteB}})
	tokens := manager.ListUserPersonalAccessTokens(userID)
	if len(tokens) != 1 || len(tokens[0].Resources) != 1 || tokens[0].Resources[0] != ptRouteB {
		t.Fatalf("want one token for route B: %d %+v", rec.Code, tokens)
	}
	body := rec.Body.String()
	for _, want := range []string{`name="resources" value="` + ptRouteA + `"`, "mgw_", ptRouteB} {
		if !strings.Contains(body, want) {
			t.Fatalf("account page lacks %q", want)
		}
	}
}

func TestAccountPageMarksOldGatewayWideTokens(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	userID := manager.ListUsers()[0].ID
	if _, _, err := manager.CreatePersonalAccessToken(userID, "old", time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	session := sessionCookieFor(t, manager, "admin@example.com")
	page := func() string {
		req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/account", nil)
		req.AddCookie(session)
		rec := httptest.NewRecorder()
		manager.HandleAccount(rec, req)
		return rec.Body.String()
	}
	if body := page(); !strings.Contains(body, "alle Routen (alter Token)") {
		t.Fatalf("an old token must be marked as gateway-wide")
	}
	manager.cfg.RequireBoundPersonalTokens = true
	if body := page(); !strings.Contains(body, "wird abgelehnt") {
		t.Fatalf("an old token must be marked as refused once the switch is on")
	}
}

func TestPasswordChangeRevokesOAuthLoginsAndOptionallyPersonalTokens(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	userID := manager.ListUsers()[0].ID
	other, err := manager.CreateUser("other@example.com", "other-secret-password", false)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	client, err := manager.registerClient("Claude", []string{"https://claude.ai/api/mcp/auth_callback"}, nil, nil, "none")
	if err != nil {
		t.Fatalf("register client: %v", err)
	}
	issue := func(user string) *tokenResponse {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return manager.issueTokenSetLocked(time.Now(), user, client.ID, "", "mcp", ptRouteA)
	}
	mine, theirs := issue(userID), issue(other.ID)
	personal, _, err := manager.CreatePersonalAccessToken(userID, "cli", time.Hour, ptRouteA)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	if err := manager.changeUserPassword(userID, "super-secret-password", "fresh-secret-password", "", false); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if _, err := manager.ValidateAccessToken(mine.AccessToken, ptRouteA); err == nil {
		t.Fatalf("the access token must end with the old password")
	}
	if _, err := manager.refreshToken(client.ID, "", "none", mine.RefreshToken, ptRouteA); err == nil {
		t.Fatalf("the refresh token must end with the old password")
	}
	if _, err := manager.ValidateAccessToken(theirs.AccessToken, ptRouteA); err != nil {
		t.Fatalf("another user's login must stay: %v", err)
	}
	if _, err := manager.ValidateAccessToken(personal, ptRouteA); err != nil {
		t.Fatalf("personal tokens stay when the box is not ticked: %v", err)
	}

	if err := manager.changeUserPassword(userID, "fresh-secret-password", "third-secret-password", "", true); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if _, err := manager.ValidateAccessToken(personal, ptRouteA); err == nil {
		t.Fatalf("personal tokens must end when the box is ticked")
	}

	// The admin reset does the same.
	again := issue(userID)
	personal, _, _ = manager.CreatePersonalAccessToken(userID, "cli", time.Hour, ptRouteA)
	if err := manager.SetUserPassword(userID, "fourth-secret-password", true); err != nil {
		t.Fatalf("admin reset: %v", err)
	}
	if _, err := manager.ValidateAccessToken(again.AccessToken, ptRouteA); err == nil {
		t.Fatalf("an admin reset must end OAuth logins")
	}
	if _, err := manager.ValidateAccessToken(personal, ptRouteA); err == nil {
		t.Fatalf("an admin reset with the box ticked must end personal tokens")
	}
}
