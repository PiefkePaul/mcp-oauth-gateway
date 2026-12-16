package gateway

import (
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
	if rec := browserRequest(server, http.MethodPost, "/account/tokens/create", cookies, url.Values{"name": {"CI"}, "expires_days": {"30"}}); rec.Code >= 400 {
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
