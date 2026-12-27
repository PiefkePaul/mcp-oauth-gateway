package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func slSession(t *testing.T, manager *Manager, token string) *sessionRecord {
	t.Helper()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	session, ok := manager.data.Sessions[tokenKey(token)]
	if !ok {
		t.Fatalf("no such session")
	}
	return session
}

func TestSessionCookieCarriesTheHostPrefixOverHTTPS(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	rec := sfPasswordStep(manager, sfEmail, "")
	var session *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == sessionCookieName && cookie.Value != "" {
			t.Fatalf("over HTTPS no session cookie without the prefix may be set")
		}
		if cookie.Name == "__Host-"+sessionCookieName {
			session = cookie
		}
	}
	// The browser rules for the prefix: Secure, Path=/ and no Domain.
	if session == nil || !session.Secure || session.Path != "/" || session.Domain != "" || !session.HttpOnly {
		t.Fatalf("unexpected session cookie: %#v", session)
	}
	if !sfSessionWorks(manager, session) {
		t.Fatalf("the session must work under the prefixed name")
	}
	// The same token under the old name is what a sibling subdomain could
	// plant. It must not count.
	if sfSessionWorks(manager, &http.Cookie{Name: sessionCookieName, Value: session.Value}) {
		t.Fatalf("over HTTPS a session cookie without the prefix must not be read")
	}
}

func TestSessionCookieKeepsItsNameOnDirectHTTP(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	userID := sfUser(t, manager, sfEmail).ID
	direct := func() *http.Request { return httptest.NewRequest(http.MethodGet, "http://nas:40013/account", nil) }
	rec := httptest.NewRecorder()
	if err := manager.startSession(rec, direct(), userID); err != nil {
		t.Fatalf("start session: %v", err)
	}
	session := sfCookie(rec, sessionCookieName)
	if session == nil || session.Secure {
		t.Fatalf("direct HTTP access needs the plain cookie without Secure: %#v", session)
	}
	req := direct()
	req.AddCookie(session)
	if _, err := manager.identityFromSession(req); err != nil {
		t.Fatalf("the session must work on direct HTTP: %v", err)
	}
}

func TestLoginEndsTheSessionOfAnOldCookieName(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	userID := sfUser(t, manager, sfEmail).ID
	manager.mu.Lock()
	manager.data.Sessions[tokenKey("old-token")] = &sessionRecord{UserID: userID, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	manager.mu.Unlock()
	old := &http.Cookie{Name: sessionCookieName, Value: "old-token"}

	rec := httptest.NewRecorder()
	form := url.Values{"email": {sfEmail}, "password": {sfPassword}}
	manager.HandleAccountLogin(rec, sfRequest(http.MethodPost, "/account/login", form, old))
	if sfCookie(rec, testSessionCookie) == nil {
		t.Fatalf("login failed: %d", rec.Code)
	}
	expired := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == sessionCookieName && cookie.Value == "" && cookie.MaxAge < 0 {
			expired = true
		}
	}
	if !expired {
		t.Fatalf("the login must remove the cookie with the old name")
	}
	manager.mu.Lock()
	_, still := manager.data.Sessions[tokenKey("old-token")]
	manager.mu.Unlock()
	if still {
		t.Fatalf("the session of the old cookie must end")
	}
}

func TestAdminSessionsAreShorter(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.SessionTTL = 30 * 24 * time.Hour
	manager.cfg.AdminSessionTTL = 7 * 24 * time.Hour
	if _, err := manager.CreateUser("member@example.com", sfPassword, false); err != nil {
		t.Fatalf("create user: %v", err)
	}
	lifetime := func(email string) (time.Duration, *http.Cookie) {
		cookie := sessionCookieFor(t, manager, email)
		session := slSession(t, manager, cookie.Value)
		if got := time.Until(cookie.Expires); got > time.Duration(session.ExpiresAt-session.CreatedAt)*time.Second+time.Minute {
			t.Fatalf("the cookie must not outlive the session: %s", got)
		}
		return time.Duration(session.ExpiresAt-session.CreatedAt) * time.Second, cookie
	}
	if got, _ := lifetime(sfEmail); got != 7*24*time.Hour {
		t.Fatalf("admin session lasts %s, want 7 days", got)
	}
	got, member := lifetime("member@example.com")
	if got != 30*24*time.Hour {
		t.Fatalf("member session lasts %s, want 30 days", got)
	}

	// A member session from eight days ago is fine, until the account
	// becomes admin: then the admin lifetime applies to it as well.
	record := slSession(t, manager, member.Value)
	manager.mu.Lock()
	record.CreatedAt = time.Now().Add(-8 * 24 * time.Hour).Unix()
	manager.mu.Unlock()
	if !sfSessionWorks(manager, member) {
		t.Fatalf("a member session of eight days must still work")
	}
	manager.mu.Lock()
	sfUser(t, manager, "member@example.com").IsAdmin = true
	manager.mu.Unlock()
	if sfSessionWorks(manager, member) {
		t.Fatalf("an eight day old session must end once the account is admin")
	}
	manager.mu.Lock()
	_, still := manager.data.Sessions[tokenKey(member.Value)]
	manager.mu.Unlock()
	if still {
		t.Fatalf("the ended session must leave the store")
	}
}

func TestAdminSessionLifetimeForSessionsWithoutAStartTime(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.SessionTTL = 30 * 24 * time.Hour
	manager.cfg.AdminSessionTTL = 7 * 24 * time.Hour
	userID := sfUser(t, manager, sfEmail).ID
	// Sessions written before the start time existed ran 30 days from
	// their start. One with 25 days left is five days old, one with 20
	// days left is ten days old.
	put := func(token string, left time.Duration) *http.Cookie {
		manager.mu.Lock()
		manager.data.Sessions[tokenKey(token)] = &sessionRecord{UserID: userID, ExpiresAt: time.Now().Add(left).Unix()}
		manager.mu.Unlock()
		return &http.Cookie{Name: testSessionCookie, Value: token}
	}
	if !sfSessionWorks(manager, put("young", 25*24*time.Hour)) {
		t.Fatalf("a five day old admin session must work")
	}
	if sfSessionWorks(manager, put("old", 20*24*time.Hour)) {
		t.Fatalf("a ten day old admin session must end")
	}
}

func TestAdminSessionTTLNeverExtendsTheGeneralOne(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.SessionTTL = 24 * time.Hour
	manager.cfg.AdminSessionTTL = 7 * 24 * time.Hour
	session := slSession(t, manager, sessionCookieFor(t, manager, sfEmail).Value)
	if got := time.Duration(session.ExpiresAt-session.CreatedAt) * time.Second; got != 24*time.Hour {
		t.Fatalf("admin session lasts %s, want the general 24 hours", got)
	}
	manager.cfg.AdminSessionTTL = 0
	session = slSession(t, manager, sessionCookieFor(t, manager, sfEmail).Value)
	if got := time.Duration(session.ExpiresAt-session.CreatedAt) * time.Second; got != 24*time.Hour {
		t.Fatalf("without an admin lifetime the general one applies, got %s", got)
	}
}

func TestAdminAreaAsksAgainAfterTheReconfirmTime(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.AdminReconfirmAfter = 12 * time.Hour
	needed := func(session *http.Cookie) bool {
		req := sfRequest(http.MethodGet, "/admin", nil, session)
		identity, err := manager.identityFromSession(req)
		if err != nil {
			t.Fatalf("session: %v", err)
		}
		return manager.AdminConfirmationNeeded(req, identity)
	}

	// Without a factor there is nothing to confirm with.
	if needed(sessionCookieFor(t, manager, sfEmail)) {
		t.Fatalf("an account without a second factor must not be asked")
	}
	sfEnable(t, manager, sfEmail)
	if needed(sfSignedIn(t, manager, 11*time.Hour)) {
		t.Fatalf("a check of 11 hours ago is recent enough")
	}
	stale := sfSignedIn(t, manager, 13*time.Hour)
	if !needed(stale) {
		t.Fatalf("a check of 13 hours ago must be renewed")
	}
	manager.cfg.AdminReconfirmAfter = 0
	if needed(stale) {
		t.Fatalf("zero turns the renewed check off")
	}
}

func TestConfirmPageRenewsTheCheckWithACode(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.AdminReconfirmAfter = 12 * time.Hour
	secret, codes := sfEnable(t, manager, sfEmail)
	stale := sfSignedIn(t, manager, 13*time.Hour)
	needed := func() bool {
		req := sfRequest(http.MethodGet, "/admin", nil, stale)
		identity, _ := manager.identityFromSession(req)
		return manager.AdminConfirmationNeeded(req, identity)
	}
	post := func(form url.Values) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		manager.HandleAccountConfirm(rec, sfRequest(http.MethodPost, "/account/confirm", form, stale))
		return rec
	}

	rec := httptest.NewRecorder()
	manager.HandleAccountConfirm(rec, sfRequest(http.MethodGet, "/account/confirm?next=%2Fadmin%3Ftab%3Dusers", nil, stale))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `name="second_factor_code"`) || !strings.Contains(body, `name="next" value="/admin?tab=users"`) {
		t.Fatalf("expected the confirmation page with the target: %d %s", rec.Code, body)
	}
	if rec.Header().Get("Cache-Control") != "no-store, no-transform" {
		t.Fatalf("the page must not be cached or transformed: %q", rec.Header().Get("Cache-Control"))
	}

	if rec = post(url.Values{"next": {"/admin?tab=users"}}); rec.Code != http.StatusOK || !needed() {
		t.Fatalf("no code, no confirmation: %d", rec.Code)
	}
	if rec = post(url.Values{"next": {"/admin?tab=users"}, "second_factor_code": {sfWrongCode(t, secret)}}); rec.Code != http.StatusOK || !needed() {
		t.Fatalf("a wrong code must not confirm: %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `name="next" value="/admin?tab=users"`) {
		t.Fatalf("the target must survive a wrong code")
	}
	rec = post(url.Values{"next": {"/admin?tab=users"}, "second_factor_code": {sfCode(t, secret, 0)}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin?tab=users" || needed() {
		t.Fatalf("a valid code must confirm and lead on: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// A recovery code counts too, and a target on another host does not.
	stale = sfSignedIn(t, manager, 13*time.Hour)
	rec = post(url.Values{"next": {"//evil.example/x"}, "second_factor_code": {codes[0]}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" || needed() {
		t.Fatalf("recovery code: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestConfirmPageNeedsASessionAndTheCSRFToken(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.AdminReconfirmAfter = 12 * time.Hour
	secret, _ := sfEnable(t, manager, sfEmail)

	rec := httptest.NewRecorder()
	manager.HandleAccountConfirm(rec, sfRequest(http.MethodGet, "/account/confirm?next=%2Fadmin", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/login?next=%2Fadmin" {
		t.Fatalf("without a session the page leads to the login: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	stale := sfSignedIn(t, manager, 13*time.Hour)
	req := sfRequest(http.MethodPost, "/account/confirm", url.Values{"second_factor_code": {sfCode(t, secret, 0)}}, stale)
	req.Form = nil
	req.PostForm = nil
	req.Body = http.NoBody
	req.URL.RawQuery = "second_factor_code=" + sfCode(t, secret, 0) + "&csrf_token=other"
	rec = httptest.NewRecorder()
	manager.HandleAccountConfirm(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a wrong CSRF token must be refused: %d", rec.Code)
	}
	identity, _ := manager.identityFromSession(sfRequest(http.MethodGet, "/admin", nil, stale))
	if !manager.AdminConfirmationNeeded(sfRequest(http.MethodGet, "/admin", nil, stale), identity) {
		t.Fatalf("a refused request must not confirm")
	}

	// An account without a factor has nothing to confirm and goes on.
	other := newTestManager(t, sfEmail, sfPassword)
	rec = httptest.NewRecorder()
	other.HandleAccountConfirm(rec, sfRequest(http.MethodGet, "/account/confirm?next=%2Fadmin", nil, sessionCookieFor(t, other, sfEmail)))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" {
		t.Fatalf("without a factor the page leads on: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestConfirmPageRenewsTheCheckWithAPasskey(t *testing.T) {
	manager, device, _ := pkAccount(t)
	manager.cfg.AdminReconfirmAfter = 12 * time.Hour
	stale := sfSignedIn(t, manager, 13*time.Hour)
	needed := func() bool {
		req := sfRequest(http.MethodGet, "/admin", nil, stale)
		identity, _ := manager.identityFromSession(req)
		return manager.AdminConfirmationNeeded(req, identity)
	}

	rec := httptest.NewRecorder()
	manager.HandleAccountConfirm(rec, sfRequest(http.MethodGet, "/account/confirm?next=%2Fadmin", nil, stale))
	body := rec.Body.String()
	if !strings.Contains(body, `action="/account/confirm" data-passkey="get" data-passkey-begin="/account/2fa/passkey/confirm/begin"`) || !strings.Contains(body, ">Wiederherstellungscode</label>") {
		t.Fatalf("an account with a passkey is offered the passkey and a recovery code: %s", body)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("the page needs the passkey script")
	}

	pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, stale)
	rec = pkCall(manager.HandleAccountConfirm, "/account/confirm", url.Values{"passkey_response": {"{}"}, "next": {"/admin?tab=users"}}, stale)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "nicht angenommen") || !needed() {
		t.Fatalf("a wrong answer must not confirm: %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `name="next" value="/admin?tab=users"`) {
		t.Fatalf("the target must survive a wrong answer")
	}

	begin := pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, stale)
	rec = pkCall(manager.HandleAccountConfirm, "/account/confirm", url.Values{"passkey_response": {device.assert(t, begin.Body.String())}, "next": {"/admin?tab=users"}}, stale)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin?tab=users" || needed() {
		t.Fatalf("the passkey must confirm and lead on: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}
