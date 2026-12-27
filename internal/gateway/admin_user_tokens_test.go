package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The admin sees a user's personal tokens with their routes, never the token
// itself, and can revoke one (issue 64).
func TestAdminSeesAndRevokesPersonalTokensOfAUser(t *testing.T) {
	server := newTestServer(t)
	admin := adminTestSession(t, server)
	userID, member := loginTestUser(t, server, "member@example.com")
	otherID, _ := loginTestUser(t, server, "other@example.com")

	raw, bound, err := server.authManager.CreatePersonalAccessToken(userID, "CI-Token", 0, "https://mcp.example.com/alpha", "https://mcp.example.com/beta")
	if err != nil {
		t.Fatal(err)
	}
	_, old, err := server.authManager.CreatePersonalAccessToken(userID, "Alt-Token", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, foreign, err := server.authManager.CreatePersonalAccessToken(otherID, "Fremd-Token", 0, "https://mcp.example.com/alpha")
	if err != nil {
		t.Fatal(err)
	}

	rec := browserRequest(server, http.MethodGet, "/admin?tab=users&user="+userID, admin, nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("user detail: %d", rec.Code)
	}
	for _, want := range []string{"CI-Token", "https://mcp.example.com/alpha", "https://mcp.example.com/beta", "Alt-Token", "noch nie", "ohne Ablauf", `action="/admin/users/tokens/delete"`, `value="` + bound.ID + `"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("user detail lacks %q", want)
		}
	}
	if !strings.Contains(body, "ohne Routen, wird abgelehnt") && !strings.Contains(body, "alle Routen (alter Token)") {
		t.Fatalf("a token without routes must be marked")
	}
	if strings.Contains(body, raw) || strings.Contains(body, strings.TrimPrefix(raw, "mgw_")) {
		t.Fatalf("the page must never show the token itself")
	}
	if strings.Contains(body, "Fremd-Token") {
		t.Fatalf("tokens of another user must not show up")
	}

	form := func(user, token string) url.Values {
		return url.Values{"csrf_token": {adminTestCSRF}, "user_id": {user}, "token_id": {token}}
	}
	// A member cannot revoke through the admin path.
	rec = browserRequest(server, http.MethodPost, "/admin/users/tokens/delete", member, form(userID, bound.ID))
	if n := len(server.authManager.ListUserPersonalAccessTokens(userID)); n != 2 {
		t.Fatalf("a member revoked a token through the admin path: %d left, status %d", n, rec.Code)
	}
	// Without the CSRF token nothing happens.
	// (browserRequest always adds the token, so this request is built by hand.)
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/admin/users/tokens/delete", strings.NewReader(url.Values{"user_id": {userID}, "token_id": {bound.ID}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range admin {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || len(server.authManager.ListUserPersonalAccessTokens(userID)) != 2 {
		t.Fatalf("revoke without CSRF token: %d", rec.Code)
	}
	// GET is refused.
	rec = browserRequest(server, http.MethodGet, "/admin/users/tokens/delete", admin, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET must be refused: %d", rec.Code)
	}
	// A token of another user is not reachable under this user's id.
	rec = browserRequest(server, http.MethodPost, "/admin/users/tokens/delete", admin, form(userID, foreign.ID))
	if rec.Code != http.StatusBadRequest || len(server.authManager.ListUserPersonalAccessTokens(otherID)) != 1 {
		t.Fatalf("token of another user under the wrong user id: %d", rec.Code)
	}

	rec = browserRequest(server, http.MethodPost, "/admin/users/tokens/delete", admin, form(userID, bound.ID))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/admin") {
		t.Fatalf("revoke: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	left := server.authManager.ListUserPersonalAccessTokens(userID)
	if len(left) != 1 || left[0].ID != old.ID {
		t.Fatalf("exactly the chosen token must be gone: %+v", left)
	}
	if _, err := server.authManager.ValidateAccessToken(raw, "https://mcp.example.com/alpha"); err == nil {
		t.Fatalf("the revoked token must no longer be accepted")
	}

	// The list shows how many tokens each user has.
	rec = browserRequest(server, http.MethodGet, "/admin?tab=users", admin, nil)
	if !strings.Contains(rec.Body.String(), "<th>Tokens</th>") {
		t.Fatalf("the user list must have a token column")
	}
}
