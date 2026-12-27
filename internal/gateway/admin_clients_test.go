package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func postClientAdminForm(t *testing.T, server *Server, path string, cookies []*http.Cookie, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func registerTestOAuthClient(t *testing.T, server *Server, redirectURI string) string {
	t.Helper()
	body := `{"client_name":"Open WebUI","redirect_uris":["` + redirectURI + `"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"client_secret_post"}`
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register client: %d %s", rec.Code, rec.Body.String())
	}
	clients := server.authManager.ListOAuthClients()
	for _, client := range clients {
		if len(client.RedirectURIs) == 1 && client.RedirectURIs[0] == redirectURI {
			return client.ID
		}
	}
	t.Fatalf("registered client not found")
	return ""
}

func TestAdminListsOAuthClientsAndAsksBeforeDeleting(t *testing.T) {
	server := newTestServer(t)
	cookies := adminTestSession(t, server)
	clientID := registerTestOAuthClient(t, server, "https://chat.example.org/oauth/clients/mcp:camoufox/callback")

	body := browserRequest(server, http.MethodGet, "/admin?tab=users", cookies, nil).Body.String()
	for _, want := range []string{
		"OAuth-Clients",
		clientID,
		"https://chat.example.org/oauth/clients/mcp:camoufox/callback",
		`action="/admin/clients/delete"`,
		`name="confirm_client_delete"`,
		`<details class="confirm">`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin users tab lacks %q", want)
		}
	}
	if strings.Contains(body, "abgelehnt</span>") {
		t.Fatalf("an https client must not be marked as refused")
	}
}

func TestAdminClientDeleteNeedsCSRFAndConfirmation(t *testing.T) {
	server := newTestServer(t)
	cookies := adminTestSession(t, server)
	clientID := registerTestOAuthClient(t, server, "https://chat.example.org/oauth/clients/mcp:camoufox/callback")

	// Without a CSRF token nothing happens.
	if rec := postClientAdminForm(t, server, "/admin/clients/delete", cookies, url.Values{"client_id": {clientID}, "confirm_client_delete": {"1"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete without CSRF token: %d", rec.Code)
	}
	// The form's required box is only checked by the browser.
	if rec := postClientAdminForm(t, server, "/admin/clients/delete", cookies, url.Values{"client_id": {clientID}, "csrf_token": {adminTestCSRF}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete without confirmation: %d", rec.Code)
	}
	// Without an admin session nothing happens either.
	if rec := postClientAdminForm(t, server, "/admin/clients/delete", nil, url.Values{"client_id": {clientID}, "confirm_client_delete": {"1"}, "csrf_token": {adminTestCSRF}}); rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "/admin") {
		t.Fatalf("delete without a session must not reach the admin area: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if got := len(server.authManager.ListOAuthClients()); got != 1 {
		t.Fatalf("the client must still exist, got %d clients", got)
	}

	rec := postClientAdminForm(t, server, "/admin/clients/delete", cookies, url.Values{"client_id": {clientID}, "confirm_client_delete": {"1"}, "csrf_token": {adminTestCSRF}})
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "tab=users") {
		t.Fatalf("delete: %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if got := len(server.authManager.ListOAuthClients()); got != 0 {
		t.Fatalf("the client must be gone, got %d clients", got)
	}
	if rec := postClientAdminForm(t, server, "/admin/clients/delete", cookies, url.Values{"client_id": {clientID}, "confirm_client_delete": {"1"}, "csrf_token": {adminTestCSRF}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("deleting an unknown client: %d", rec.Code)
	}
}
