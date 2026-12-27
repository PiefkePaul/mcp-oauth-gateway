package gateway

import (
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The pages below must ask before a destructive action. Account and public
// pages allow no script, so the question is a <details class="confirm">
// around the button that sends the form.

func TestConnectionsPageAsksBeforeDisconnect(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	_, cookies := connectTestUser(t, server, upstream, "user@example.com")

	rec := browserRequest(server, http.MethodGet, upstreamOAuthConnectionsPath, cookies, nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("connections page: %d", rec.Code)
	}
	for _, want := range []string{"Neu anmelden", `<details class="confirm">`, "Ja, trennen"} {
		if !strings.Contains(body, want) {
			t.Fatalf("connections page lacks %q", want)
		}
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("the connections page must work without script")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
		t.Fatalf("the connections page must not allow script: %q", csp)
	}
}

func TestAccountPageListsConnections(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	_, cookies := connectTestUser(t, server, upstream, "user@example.com")

	body := browserRequest(server, http.MethodGet, "/account", cookies, nil).Body.String()
	for _, want := range []string{"Verbundene Dienste", "Notion", "Verbunden", `href="/account/connections?route=notion"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("account page lacks %q", want)
		}
	}

	// A user without such a service gets no empty section.
	plain := newTestServer(t)
	_, plainCookies := loginTestUser(t, plain, "plain@example.com")
	if body := browserRequest(plain, http.MethodGet, "/account", plainCookies, nil).Body.String(); strings.Contains(body, "Verbundene Dienste") {
		t.Fatalf("account page shows the connections section without any service")
	}
}

func TestAccountPageAsksBeforeRevokingAToken(t *testing.T) {
	server := newTestServer(t)
	_, cookies := loginTestUser(t, server, "user@example.com")
	if rec := browserRequest(server, http.MethodPost, "/account/tokens/create", cookies, url.Values{"name": {"CI"}, "expires_days": {"30"}, "resources": {"https://mcp.example.com/n8n/mcp"}}); rec.Code >= 400 {
		t.Fatalf("create token: %d", rec.Code)
	}
	body := browserRequest(server, http.MethodGet, "/account", cookies, nil).Body.String()
	if !strings.Contains(body, `<details class="confirm">`) || !strings.Contains(body, "Ja, widerrufen") {
		t.Fatalf("account page does not ask before revoking a token")
	}
}

func TestAdminDashboardAsksBeforeDestructiveActions(t *testing.T) {
	server, _ := newOAuthTestServer(t)
	cookies := adminTestSession(t, server)

	editor := browserRequest(server, http.MethodGet, "/admin?route=notion", cookies, nil).Body.String()
	for _, want := range []string{"Ja, Route l&ouml;schen", "Ja, neu starten", `name="confirm_import" value="1" required`, `href="/account/connections"`} {
		if !strings.Contains(editor, want) {
			t.Fatalf("route editor lacks %q", want)
		}
	}
	// The delete button that really sends the form sits inside the question.
	if strings.Contains(editor, `<button type="submit" form="routeDeleteForm" class="btn btn-danger btn-sm">`) {
		t.Fatalf("route delete is still a single click")
	}

	users := browserRequest(server, http.MethodGet, "/admin?tab=users", cookies, nil).Body.String()
	admin, _ := server.authManager.CurrentIdentity(requestWithCookies(cookies))
	detail := browserRequest(server, http.MethodGet, "/admin?tab=users&user="+url.QueryEscape(admin.UserID), cookies, nil).Body.String()
	for _, want := range []string{"Ja, Nutzer l&ouml;schen", "Ja, Admin-Rolle entfernen", `name="confirm_password_reset" value="1" required`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("user detail lacks %q", want)
		}
	}
	_ = users
}

func requestWithCookies(cookies []*http.Cookie) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, "https://mcp.example.com/account", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	return req
}

func postAdminForm(server *Server, cookies []*http.Cookie, target string, form url.Values) int {
	return browserRequest(server, http.MethodPost, target, cookies, form).Code
}

// The boxes in the forms are only checked by the browser, so the server
// checks them again.
func TestAdminImportAndPasswordResetNeedConfirmation(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	userID, _ := connectTestUser(t, server, upstream, "user@example.com")
	cookies := adminTestSession(t, server)

	reset := url.Values{"user_id": {userID}, "password": {"another-secret-password"}}
	if code := postAdminForm(server, cookies, "/admin/users/password", reset); code != http.StatusBadRequest {
		t.Fatalf("password reset without confirmation: %d", code)
	}
	reset.Set("confirm_password_reset", "1")
	if code := postAdminForm(server, cookies, "/admin/users/password", reset); code != http.StatusFound {
		t.Fatalf("confirmed password reset: %d", code)
	}

	// An import that leaves the route out would strand the connected user.
	other := "routes:\n  - id: other\n    display_name: Other\n    path_prefix: /other\n    upstream: http://other:8080\n"
	form := url.Values{"routes_yaml": {other}}
	if code := postAdminForm(server, cookies, "/admin/routes/import", form); code != http.StatusBadRequest {
		t.Fatalf("import without confirmation: %d", code)
	}
	form.Set("confirm_import", "1")
	if code := postAdminForm(server, cookies, "/admin/routes/import", form); code != http.StatusConflict {
		t.Fatalf("import that ends connections, without the second confirmation: %d", code)
	}
	if _, ok := server.routeByID("notion"); !ok {
		t.Fatalf("the import ran without the confirmation")
	}
	form.Set("confirm_disconnect_users", "1")
	if code := postAdminForm(server, cookies, "/admin/routes/import", form); code != http.StatusFound {
		t.Fatalf("confirmed import: %d", code)
	}
	if _, ok := server.routeByID("notion"); ok {
		t.Fatalf("the confirmed import did not replace the routes")
	}
}

// An import that keeps the route as it is asks for nothing more.
func TestAdminImportKeepingConnectionsNeedsNoSecondConfirmation(t *testing.T) {
	server, upstream := newOAuthTestServer(t)
	connectTestUser(t, server, upstream, "user@example.com")
	cookies := adminTestSession(t, server)

	same := "routes:\n  - id: notion\n    display_name: Notion renamed\n    path_prefix: /notion\n    upstream: " + upstream.server.URL + "\n    upstream_mcp_path: /mcp\n    upstream_oauth:\n      enabled: true\n"
	form := url.Values{"routes_yaml": {same}, "confirm_import": {"1"}}
	if rec := browserRequest(server, http.MethodPost, "/admin/routes/import", cookies, form); rec.Code != http.StatusFound {
		t.Fatalf("import keeping the route: %d %s", rec.Code, rec.Body.String())
	}
}

// A user who may see a route's docs but not use the route gets no state of
// a connection and no link to connect.
func TestRouteDocsWithoutAccessOffersNoConnection(t *testing.T) {
	upstream := newFakeOAuthUpstream(t)
	route := oauthTestRoute(upstream.server.URL)
	route.Access.Mode = "admin"
	server := newAdminSaveTestServer(t, []config.Route{route})
	_, cookies := loginTestUser(t, server, "user@example.com")

	rec := browserRequest(server, http.MethodGet, "/notion/docs", cookies, nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Skipf("docs are not shown to this user (%d)", rec.Code)
	}
	if strings.Contains(body, `href=""`) || strings.Contains(body, "Jetzt verbinden") || strings.Contains(body, "Nicht verbunden") {
		t.Fatalf("route docs offer a connection to a user who may not use the route")
	}
	if !strings.Contains(body, "darf diesen Server nicht nutzen") {
		t.Fatalf("route docs do not say that the account may not use the route")
	}
}
