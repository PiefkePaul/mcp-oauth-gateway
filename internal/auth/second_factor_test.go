package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	sfEmail    = "admin@example.com"
	sfPassword = "super-secret-password"
	sfClient   = "203.0.113.7:4000"
)

func sfRequest(method, path string, form url.Values, cookies ...*http.Cookie) *http.Request {
	var req *http.Request
	if method == http.MethodPost {
		if form == nil {
			form = url.Values{}
		}
		form.Set("csrf_token", "csrf")
		req = httptest.NewRequest(method, "https://mcp.example.com"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, "https://mcp.example.com"+path, nil)
	}
	req.AddCookie(&http.Cookie{Name: "__Host-" + csrfCookieName, Value: "csrf"})
	for _, cookie := range cookies {
		if cookie != nil {
			req.AddCookie(cookie)
		}
	}
	req.RemoteAddr = sfClient
	return req
}

func sfCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name && cookie.Value != "" {
			return cookie
		}
	}
	return nil
}

func sfUser(t *testing.T, manager *Manager, email string) *userRecord {
	t.Helper()
	user, ok := manager.data.Users[manager.data.EmailIndex[email]]
	if !ok {
		t.Fatalf("unknown user %s", email)
	}
	return user
}

// sfEnable gives the account a second factor the way the setup does and
// returns the secret and the recovery codes.
func sfEnable(t *testing.T, manager *Manager, email string) (string, []string) {
	t.Helper()
	secret := newTOTPSecret()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	codes := manager.enableSecondFactorLocked(sfUser(t, manager, email), secret, 0, time.Now())
	if err := manager.saveLocked(); err != nil {
		t.Fatalf("save: %v", err)
	}
	return secret, codes
}

func sfCode(t *testing.T, secret string, stepOffset int64) string {
	t.Helper()
	code, err := totpCodeForStep(secret, totpStep(time.Now())+stepOffset)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	return code
}

// sfWrongCode returns a code that none of the accepted steps produces.
func sfWrongCode(t *testing.T, secret string) string {
	t.Helper()
	taken := map[string]bool{}
	for offset := int64(-2); offset <= 2; offset++ {
		taken[sfCode(t, secret, offset)] = true
	}
	for _, candidate := range []string{"000000", "111111", "222222", "333333", "444444", "555555"} {
		if !taken[candidate] {
			return candidate
		}
	}
	t.Fatal("no wrong code found")
	return ""
}

// sfPasswordStep sends the right password and returns the response.
func sfPasswordStep(manager *Manager, email, next string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	form := url.Values{"email": {email}, "password": {sfPassword}}
	if next != "" {
		form.Set("next", next)
	}
	manager.HandleAccountLogin(rec, sfRequest(http.MethodPost, "/account/login", form))
	return rec
}

func sfSessionWorks(manager *Manager, session *http.Cookie) bool {
	if session == nil {
		return false
	}
	_, err := manager.identityFromSession(sfRequest(http.MethodGet, "/account", nil, session))
	return err == nil
}

func sfSessionCount(manager *Manager) int {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return len(manager.data.Sessions)
}

func TestTOTPMatchesTheRFC6238Vector(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, time 59 s: 94287082, of which an
	// authenticator app shows the last six digits.
	secret := totpEncoding.EncodeToString([]byte("12345678901234567890"))
	code, err := totpCodeForStep(secret, 59/totpPeriodSeconds)
	if err != nil || code != "287082" {
		t.Fatalf("got %q, %v", code, err)
	}
	// 1111111109 s: 07081804.
	code, _ = totpCodeForStep(secret, 1111111109/totpPeriodSeconds)
	if code != "081804" {
		t.Fatalf("got %q", code)
	}
}

func TestTOTPAcceptsOneStepOfDriftAndNoCodeTwice(t *testing.T) {
	secret := newTOTPSecret()
	now := time.Now()
	current := totpStep(now)
	for _, offset := range []int64{-1, 0, 1} {
		code, _ := totpCodeForStep(secret, current+offset)
		if step, ok := matchTOTP(secret, code, now, 0); !ok || step != current+offset {
			t.Fatalf("offset %d must be accepted, got %d %t", offset, step, ok)
		}
	}
	for _, offset := range []int64{-2, 2} {
		code, _ := totpCodeForStep(secret, current+offset)
		// A far step can collide with a near one by chance (1 in a million).
		near := false
		for _, o := range []int64{-1, 0, 1} {
			if c, _ := totpCodeForStep(secret, current+o); c == code {
				near = true
			}
		}
		if _, ok := matchTOTP(secret, code, now, 0); ok && !near {
			t.Fatalf("offset %d must be refused", offset)
		}
	}
	code, _ := totpCodeForStep(secret, current)
	if _, ok := matchTOTP(secret, code, now, current); ok {
		t.Fatalf("a code of an already used step must be refused")
	}
	if _, ok := matchTOTP(secret, "12345", now, 0); ok {
		t.Fatalf("a short code must be refused")
	}
}

func TestLoginWithSecondFactorNeedsBothSteps(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)

	rec := sfPasswordStep(manager, sfEmail, "/authorize?client_id=abc&state=1")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/login/2fa" {
		t.Fatalf("the password step must lead to the second step: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if sfCookie(rec, testSessionCookie) != nil || sfSessionCount(manager) != 0 {
		t.Fatalf("there must be no session after the password alone")
	}
	pending := sfCookie(rec, pendingLoginCookieName)
	if pending == nil || !pending.HttpOnly || !pending.Secure {
		t.Fatalf("expected a protected cookie for the pending login: %+v", pending)
	}

	// The pending login is not a session.
	if sfSessionWorks(manager, &http.Cookie{Name: testSessionCookie, Value: pending.Value}) {
		t.Fatalf("the pending login must not work as a session")
	}

	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodGet, "/account/login/2fa", nil, pending))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="code"`) {
		t.Fatalf("expected the code form: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfWrongCode(t, secret)}}, pending))
	if rec.Code != http.StatusOK || sfCookie(rec, testSessionCookie) != nil || sfSessionCount(manager) != 0 {
		t.Fatalf("a wrong code must not start a session: %d", rec.Code)
	}

	code := sfCode(t, secret, 0)
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {code}}, pending))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/authorize?client_id=abc&state=1" {
		t.Fatalf("the right code must continue to next: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	session := sfCookie(rec, testSessionCookie)
	if !sfSessionWorks(manager, session) {
		t.Fatalf("expected a working session after both steps")
	}

	// The pending login is used up.
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 1)}}, pending))
	if rec.Header().Get("Location") != "/account/login" || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a used pending login must lead back to the login: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// The same code does not work a second time, in a new login either.
	pending = sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {code}}, pending))
	if rec.Code != http.StatusOK || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a code must not be accepted twice: %d", rec.Code)
	}
}

func TestSecondStepWithoutPendingLoginLeadsToTheLogin(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	for _, cookie := range []*http.Cookie{nil, {Name: pendingLoginCookieName, Value: "made-up"}} {
		rec := httptest.NewRecorder()
		manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 0)}}, cookie))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/login" || sfSessionCount(manager) != 0 {
			t.Fatalf("a code without the password step must not sign in: %d", rec.Code)
		}
	}
}

func TestPendingLoginExpires(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	manager.mu.Lock()
	manager.pendingLogins[pending.Value].ExpiresAt = time.Now().Add(-time.Second)
	manager.mu.Unlock()
	rec := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 0)}}, pending))
	if rec.Header().Get("Location") != "/account/login" || sfSessionCount(manager) != 0 {
		t.Fatalf("an expired pending login must not sign in: %d", rec.Code)
	}
}

func TestRecoveryCodeWorksOnceAndIsStoredAsHash(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	_, codes := sfEnable(t, manager, sfEmail)
	if len(codes) != recoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", recoveryCodeCount, len(codes))
	}
	manager.mu.Lock()
	for _, hash := range sfUser(t, manager, sfEmail).RecoveryCodeHashes {
		for _, code := range codes {
			if hash == code || strings.Contains(hash, normalizeSecondFactorInput(code)) {
				t.Fatalf("recovery codes must not be stored readable")
			}
		}
	}
	manager.mu.Unlock()

	pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	rec := httptest.NewRecorder()
	// Typed in upper case and with spaces.
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {" " + strings.ToUpper(codes[3]) + " "}}, pending))
	if rec.Code != http.StatusFound || !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("a recovery code must sign in: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(rec.Header().Get("Location"), "/account/2fa?notice=recovery") {
		t.Fatalf("a recovery login must stop at the factor page: %q", rec.Header().Get("Location"))
	}
	manager.mu.Lock()
	left := len(sfUser(t, manager, sfEmail).RecoveryCodeHashes)
	manager.mu.Unlock()
	if left != recoveryCodeCount-1 {
		t.Fatalf("the used code must be gone, %d left", left)
	}

	pending = sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {codes[3]}}, pending))
	if rec.Code != http.StatusOK || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a recovery code must not work twice: %d", rec.Code)
	}
}

func TestWrongCodesCountIntoTheLoginThrottle(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	wrong := sfWrongCode(t, secret)

	blocked := false
	for attempt := 0; attempt < loginPairLimit+2 && !blocked; attempt++ {
		// The right password in between must not clear the count.
		step := sfPasswordStep(manager, sfEmail, "")
		if step.Code == http.StatusTooManyRequests {
			blocked = true
			break
		}
		pending := sfCookie(step, pendingLoginCookieName)
		rec := httptest.NewRecorder()
		manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {wrong}}, pending))
		if rec.Code == http.StatusTooManyRequests {
			blocked = true
		}
		if attempt >= loginPairLimit && !blocked {
			t.Fatalf("attempt %d was still let through", attempt)
		}
	}
	if !blocked {
		t.Fatalf("wrong codes must block the login")
	}
	if sfSessionCount(manager) != 0 {
		t.Fatalf("no session may exist")
	}
}

func TestPendingLoginEndsAfterTooManyWrongCodes(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	manager.mu.Lock()
	manager.pendingLogins[pending.Value].Failures = pendingLoginMaxFailures - 1
	manager.mu.Unlock()
	rec := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfWrongCode(t, secret)}}, pending))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/login" {
		t.Fatalf("the pending login must end: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	manager.mu.Lock()
	_, still := manager.pendingLogins[pending.Value]
	manager.mu.Unlock()
	if still {
		t.Fatalf("the pending login must be gone")
	}
}

func TestSessionWithoutSecondStepIsRefusedOnceAFactorExists(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sessionCookieFor(t, manager, sfEmail)
	if !sfSessionWorks(manager, session) {
		t.Fatalf("without a factor the session works")
	}
	sfEnable(t, manager, sfEmail)
	if sfSessionWorks(manager, session) {
		t.Fatalf("a session that never passed the second step must not count for an account with a factor")
	}
}

var sfSecretPattern = regexp.MustCompile(`<p class="mono"[^>]*>([A-Z2-7 ]+)</p>`)

func sfSecretFromPage(t *testing.T, body string) string {
	t.Helper()
	match := sfSecretPattern.FindStringSubmatch(body)
	if match == nil {
		t.Fatalf("no secret on the setup page")
	}
	return strings.ReplaceAll(match[1], " ", "")
}

func TestRequiredFactorIsSetUpAtLoginBeforeAnySession(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.RequireSecondFactor = SecondFactorAdmins
	if _, err := manager.CreateUser("member@example.com", sfPassword, false); err != nil {
		t.Fatalf("create member: %v", err)
	}

	// Members are not affected by "admins".
	rec := sfPasswordStep(manager, "member@example.com", "")
	if rec.Code != http.StatusFound || !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("a member must sign in with the password alone: %d", rec.Code)
	}

	rec = sfPasswordStep(manager, sfEmail, "/admin")
	if rec.Header().Get("Location") != "/account/login/2fa/setup" || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("an admin without a factor must be sent to the setup: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	pending := sfCookie(rec, pendingLoginCookieName)

	// The code step is not a way around the setup.
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {"000000"}}, pending))
	if rec.Header().Get("Location") != "/account/login" || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("the code step must refuse a login that waits for the setup")
	}

	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactorSetup(rec, sfRequest(http.MethodGet, "/account/login/2fa/setup", nil, pending))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `src="data:image/png;base64,`) {
		t.Fatalf("expected the setup page with a QR code: %d", rec.Code)
	}
	secret := sfSecretFromPage(t, body)

	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactorSetup(rec, sfRequest(http.MethodPost, "/account/login/2fa/setup", url.Values{"code": {sfWrongCode(t, secret)}}, pending))
	if sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a wrong code must not finish the setup")
	}
	manager.mu.Lock()
	enabled := sfUser(t, manager, sfEmail).TOTPSecret != ""
	manager.mu.Unlock()
	if enabled {
		t.Fatalf("a wrong code must not activate the factor")
	}

	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactorSetup(rec, sfRequest(http.MethodPost, "/account/login/2fa/setup", url.Values{"code": {sfCode(t, secret, 0)}}, pending))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Wiederherstellungscodes") || !strings.Contains(rec.Body.String(), `href="/admin"`) {
		t.Fatalf("expected the recovery codes and the way on to next: %d", rec.Code)
	}
	if !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("expected a session after the setup")
	}
	manager.mu.Lock()
	user := sfUser(t, manager, sfEmail)
	stored, hashes := user.TOTPSecret, len(user.RecoveryCodeHashes)
	manager.mu.Unlock()
	if stored != secret || hashes != recoveryCodeCount {
		t.Fatalf("the factor must be stored with its recovery codes")
	}
}

func TestRequiringAFactorEndsSessionsOfAccountsWithoutOne(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sessionCookieFor(t, manager, sfEmail)
	manager.cfg.RequireSecondFactor = SecondFactorAdmins
	if sfSessionWorks(manager, session) {
		t.Fatalf("an admin without a factor must not keep a session once admins need one")
	}
	manager.cfg.RequireSecondFactor = SecondFactorAll
	if _, err := manager.CreateUser("member@example.com", sfPassword, false); err != nil {
		t.Fatalf("create member: %v", err)
	}
	rec := sfPasswordStep(manager, "member@example.com", "")
	if rec.Header().Get("Location") != "/account/login/2fa/setup" || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("with \"all\" a member must set up a factor too")
	}
}

func TestAccountSetupNeedsPasswordAndCode(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sessionCookieFor(t, manager, sfEmail)
	other := sessionCookieFor(t, manager, sfEmail)

	rec := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(rec, sfRequest(http.MethodGet, "/account/2fa", nil, session))
	if rec.Code != http.StatusOK {
		t.Fatalf("setup page: %d", rec.Code)
	}
	secret := sfSecretFromPage(t, rec.Body.String())

	// The page shows the same secret until it is confirmed.
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactor(rec, sfRequest(http.MethodGet, "/account/2fa", nil, session))
	if sfSecretFromPage(t, rec.Body.String()) != secret {
		t.Fatalf("reloading the page must not change the secret")
	}

	enabled := func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return sfUser(t, manager, sfEmail).TOTPSecret != ""
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorConfirm(rec, sfRequest(http.MethodPost, "/account/2fa/confirm", url.Values{"code": {sfCode(t, secret, 0)}, "current_password": {"wrong-password"}}, session))
	if enabled() {
		t.Fatalf("the setup must need the password")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorConfirm(rec, sfRequest(http.MethodPost, "/account/2fa/confirm", url.Values{"code": {sfWrongCode(t, secret)}, "current_password": {sfPassword}}, session))
	if enabled() {
		t.Fatalf("the setup must need a valid code")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorConfirm(rec, sfRequest(http.MethodPost, "/account/2fa/confirm", url.Values{"code": {sfCode(t, secret, 0)}, "current_password": {sfPassword}}, session))
	if !enabled() || !strings.Contains(rec.Body.String(), "Wiederherstellungscodes") {
		t.Fatalf("expected the factor to be active: %d", rec.Code)
	}
	if !sfSessionWorks(manager, session) {
		t.Fatalf("the session that did the setup stays signed in")
	}
	if sfSessionWorks(manager, other) {
		t.Fatalf("other sessions from before the factor must end")
	}
	if manager.secondFactorCodeNeeded(sfRequest(http.MethodGet, "/account", nil, session), sfUser(t, manager, sfEmail).ID) {
		t.Fatalf("right after the setup no further code is needed")
	}
}

// sfSignedIn returns a session that passed the second step, and ages its
// second-factor check by age.
func sfSignedIn(t *testing.T, manager *Manager, age time.Duration) *http.Cookie {
	t.Helper()
	userID := sfUser(t, manager, sfEmail).ID
	rec := httptest.NewRecorder()
	if err := manager.startSessionWithSecondFactor(rec, sfRequest(http.MethodGet, "/", nil), userID, time.Now().Add(-age)); err != nil {
		t.Fatalf("start session: %v", err)
	}
	return sfCookie(rec, testSessionCookie)
}

func TestTokenCreationNeedsAFreshSecondFactor(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.SetResourceLister(func(*Identity) []ResourceOption {
		return []ResourceOption{{URL: ptRouteA, Name: "Camoufox"}}
	})
	secret, _ := sfEnable(t, manager, sfEmail)
	userID := sfUser(t, manager, sfEmail).ID
	tokens := func() int { return len(manager.ListUserPersonalAccessTokens(userID)) }
	form := func(code string) url.Values {
		values := url.Values{"name": {"x"}, "resources": {ptRouteA}}
		if code != "" {
			values.Set("second_factor_code", code)
		}
		return values
	}

	stale := sfSignedIn(t, manager, secondFactorFreshFor+time.Minute)
	rec := httptest.NewRecorder()
	manager.HandleAccount(rec, sfRequest(http.MethodGet, "/account", nil, stale))
	if !strings.Contains(rec.Body.String(), `name="second_factor_code"`) {
		t.Fatalf("the account page must ask for a code when the check is old")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountTokenCreate(rec, sfRequest(http.MethodPost, "/account/tokens/create", form(""), stale))
	if tokens() != 0 {
		t.Fatalf("no token without a fresh check")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountTokenCreate(rec, sfRequest(http.MethodPost, "/account/tokens/create", form(sfWrongCode(t, secret)), stale))
	if tokens() != 0 {
		t.Fatalf("no token with a wrong code")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountTokenCreate(rec, sfRequest(http.MethodPost, "/account/tokens/create", form(sfCode(t, secret, 0)), stale))
	if tokens() != 1 {
		t.Fatalf("a valid code must let the token through: %s", rec.Body.String())
	}
	// The code counted as a fresh check.
	rec = httptest.NewRecorder()
	manager.HandleAccountTokenCreate(rec, sfRequest(http.MethodPost, "/account/tokens/create", form(""), stale))
	if tokens() != 2 {
		t.Fatalf("right after a check no code is needed")
	}

	fresh := sfSignedIn(t, manager, time.Minute)
	rec = httptest.NewRecorder()
	manager.HandleAccount(rec, sfRequest(http.MethodGet, "/account", nil, fresh))
	if strings.Contains(rec.Body.String(), `name="second_factor_code"`) {
		t.Fatalf("a freshly checked session must not be asked again")
	}
}

func TestPasswordChangeNeedsAFreshSecondFactor(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	stale := sfSignedIn(t, manager, secondFactorFreshFor+time.Minute)
	form := url.Values{"current_password": {sfPassword}, "new_password": {"another-long-password"}, "confirm_password": {"another-long-password"}}

	rec := httptest.NewRecorder()
	manager.HandleAccountPassword(rec, sfRequest(http.MethodPost, "/account/password", form, stale))
	if _, err := manager.authenticateUser(sfEmail, sfPassword); err != nil {
		t.Fatalf("the password must not change without a fresh check")
	}
	form.Set("second_factor_code", sfCode(t, secret, 0))
	rec = httptest.NewRecorder()
	manager.HandleAccountPassword(rec, sfRequest(http.MethodPost, "/account/password", form, stale))
	if _, err := manager.authenticateUser(sfEmail, "another-long-password"); err != nil {
		t.Fatalf("the password must change with a valid code: %d %s", rec.Code, rec.Body.String())
	}
}

func TestWrongConfirmationCodesAreThrottled(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	stale := sfSignedIn(t, manager, secondFactorFreshFor+time.Minute)
	identity, err := manager.identityFromSession(sfRequest(http.MethodGet, "/account", nil, stale))
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	wrong := sfWrongCode(t, secret)
	for i := 0; i < loginPairLimit; i++ {
		if err := manager.confirmSecondFactor(sfRequest(http.MethodPost, "/account/password", url.Values{"second_factor_code": {wrong}}, stale), identity); err == nil {
			t.Fatalf("a wrong code must be refused")
		}
	}
	err = manager.confirmSecondFactor(sfRequest(http.MethodPost, "/account/password", url.Values{"second_factor_code": {sfCode(t, secret, 0)}}, stale), identity)
	if err == nil || !strings.Contains(err.Error(), "Zu viele Fehlversuche") {
		t.Fatalf("after too many wrong codes even the right one must wait, got %v", err)
	}
}

func TestRemovingTheFactor(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	enabled := func() bool {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		return sfUser(t, manager, sfEmail).TOTPSecret != ""
	}
	stale := sfSignedIn(t, manager, secondFactorFreshFor+time.Minute)

	rec := httptest.NewRecorder()
	manager.HandleAccountSecondFactorDisable(rec, sfRequest(http.MethodPost, "/account/2fa/disable", url.Values{"second_factor_code": {sfCode(t, secret, 0)}}, stale))
	if rec.Code != http.StatusBadRequest || !enabled() {
		t.Fatalf("removing needs the confirmation box: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorDisable(rec, sfRequest(http.MethodPost, "/account/2fa/disable", url.Values{"confirm_disable": {"1"}}, stale))
	if !enabled() {
		t.Fatalf("removing needs a fresh check")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorDisable(rec, sfRequest(http.MethodPost, "/account/2fa/disable", url.Values{"confirm_disable": {"1"}, "second_factor_code": {sfCode(t, secret, 1)}}, stale))
	if enabled() {
		t.Fatalf("expected the factor to be gone: %d %s", rec.Code, rec.Body.String())
	}
	if !sfSessionWorks(manager, stale) {
		t.Fatalf("where no factor is required the session stays")
	}

	// Where it is required, removing it signs the user out.
	secret, _ = sfEnable(t, manager, sfEmail)
	manager.cfg.RequireSecondFactor = SecondFactorAdmins
	fresh := sfSignedIn(t, manager, 0)
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorDisable(rec, sfRequest(http.MethodPost, "/account/2fa/disable", url.Values{"confirm_disable": {"1"}}, fresh))
	if enabled() || sfSessionWorks(manager, fresh) || !strings.HasPrefix(rec.Header().Get("Location"), "/account/login") {
		t.Fatalf("with a required factor, removing it must end the session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	_ = secret
}

func TestNewRecoveryCodesReplaceTheOldOnes(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	_, oldCodes := sfEnable(t, manager, sfEmail)
	fresh := sfSignedIn(t, manager, 0)
	rec := httptest.NewRecorder()
	manager.HandleAccountSecondFactorRecovery(rec, sfRequest(http.MethodPost, "/account/2fa/recovery", nil, fresh))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), oldCodes[0]) {
		t.Fatalf("expected new codes: %d", rec.Code)
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	user := sfUser(t, manager, sfEmail)
	if len(user.RecoveryCodeHashes) != recoveryCodeCount {
		t.Fatalf("expected %d codes", recoveryCodeCount)
	}
	if _, ok := manager.verifySecondFactorLocked(user, oldCodes[0], time.Now()); ok {
		t.Fatalf("an old recovery code must not work any more")
	}
}

func TestAdminResetRemovesFactorAndSessions(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	userID := sfUser(t, manager, sfEmail).ID
	if err := manager.ResetUserSecondFactor(userID); err == nil {
		t.Fatalf("resetting an account without a factor must say so")
	}
	sfEnable(t, manager, sfEmail)
	session := sfSignedIn(t, manager, 0)
	if summary, _ := manager.UserByID(userID); !summary.SecondFactorEnabled {
		t.Fatalf("the user summary must show the factor")
	}
	if err := manager.ResetUserSecondFactor(userID); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if sfSessionWorks(manager, session) {
		t.Fatalf("the reset must end the user's sessions")
	}
	rec := sfPasswordStep(manager, sfEmail, "")
	if !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("after the reset the password alone signs in")
	}
}

func TestSecondFactorSurvivesAReload(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, codes := sfEnable(t, manager, sfEmail)
	reloaded, err := NewManager(manager.cfg)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	reloaded.mu.Lock()
	defer reloaded.mu.Unlock()
	user := sfUser(t, reloaded, sfEmail)
	if user.TOTPSecret != secret {
		t.Fatalf("the secret must be in the store")
	}
	if _, ok := reloaded.verifySecondFactorLocked(user, codes[0], time.Now()); !ok {
		t.Fatalf("the recovery codes must be in the store")
	}
}

func TestSecondFactorModes(t *testing.T) {
	for _, mode := range []string{"", "off", "admins", "all"} {
		if !ValidSecondFactorMode(mode) {
			t.Fatalf("%q must be valid", mode)
		}
	}
	if ValidSecondFactorMode("admin") {
		t.Fatalf("a typo must not be valid")
	}
}

// The documented way back in when no admin can pass the second step: a new
// bootstrap address creates a new admin at start, who can reset the factor
// of the locked-out account.
func TestNewBootstrapAdminIsTheWayAroundALostFactor(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	sfEnable(t, manager, sfEmail)
	lockedOut := sfUser(t, manager, sfEmail).ID

	cfg := manager.cfg
	cfg.BootstrapEmail = "rescue@example.com"
	cfg.RequireSecondFactor = SecondFactorAdmins
	restarted, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	rescue := sfUser(t, restarted, "rescue@example.com")
	if !rescue.IsAdmin {
		t.Fatalf("the new bootstrap account must be an admin")
	}
	// It is not exempt from the requirement.
	rec := sfPasswordStep(restarted, "rescue@example.com", "")
	if rec.Header().Get("Location") != "/account/login/2fa/setup" {
		t.Fatalf("the new admin must set up a factor at the first login: %q", rec.Header().Get("Location"))
	}
	if err := restarted.ResetUserSecondFactor(lockedOut); err != nil {
		t.Fatalf("reset of the locked-out account: %v", err)
	}
	if sfUser(t, restarted, sfEmail).TOTPSecret != "" {
		t.Fatalf("the locked-out account must be free of its factor")
	}
}

// A login that passed the password step with the old password must not be
// finished after the password was replaced, neither by setting up a factor
// nor with a code.
func TestPasswordResetEndsLoginsWaitingForTheSecondStep(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.RequireSecondFactor = SecondFactorAdmins
	userID := sfUser(t, manager, sfEmail).ID

	pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	rec := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactorSetup(rec, sfRequest(http.MethodGet, "/account/login/2fa/setup", nil, pending))
	secret := sfSecretFromPage(t, rec.Body.String())

	if err := manager.SetUserPassword(userID, "a-brand-new-password", true); err != nil {
		t.Fatalf("reset password: %v", err)
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactorSetup(rec, sfRequest(http.MethodPost, "/account/login/2fa/setup", url.Values{"code": {sfCode(t, secret, 0)}}, pending))
	if sfCookie(rec, testSessionCookie) != nil || sfSessionCount(manager) != 0 || sfUser(t, manager, sfEmail).TOTPSecret != "" {
		t.Fatalf("a setup started with the old password must not finish after the reset: %d", rec.Code)
	}

	// The same for an account that already has a factor, with the user's
	// own password change.
	manager.cfg.RequireSecondFactor = SecondFactorOff
	secret, _ = sfEnable(t, manager, sfEmail)
	form := url.Values{"email": {sfEmail}, "password": {"a-brand-new-password"}}
	step := httptest.NewRecorder()
	manager.HandleAccountLogin(step, sfRequest(http.MethodPost, "/account/login", form))
	pending = sfCookie(step, pendingLoginCookieName)
	if pending == nil {
		t.Fatalf("expected a pending login: %d", step.Code)
	}
	if err := manager.changeUserPassword(userID, "a-brand-new-password", "yet-another-password", "", true); err != nil {
		t.Fatalf("change password: %v", err)
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 0)}}, pending))
	if sfCookie(rec, testSessionCookie) != nil || sfSessionCount(manager) != 0 {
		t.Fatalf("a login waiting for its code must end with the password change: %d", rec.Code)
	}
}

// A second session of the same account must not learn the secret another
// session is setting up, and cannot confirm it either.
func TestFactorSetupBelongsToOneSession(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	mine := sessionCookieFor(t, manager, sfEmail)
	other := sessionCookieFor(t, manager, sfEmail)

	rec := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(rec, sfRequest(http.MethodGet, "/account/2fa", nil, mine))
	secret := sfSecretFromPage(t, rec.Body.String())
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactor(rec, sfRequest(http.MethodGet, "/account/2fa", nil, other))
	otherSecret := sfSecretFromPage(t, rec.Body.String())
	if otherSecret == secret {
		t.Fatalf("another session must not see the secret being set up")
	}

	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactorConfirm(rec, sfRequest(http.MethodPost, "/account/2fa/confirm", url.Values{"code": {sfCode(t, secret, 0)}, "current_password": {sfPassword}}, mine))
	manager.mu.Lock()
	stored := sfUser(t, manager, sfEmail).TOTPSecret
	left := len(manager.enrollments)
	manager.mu.Unlock()
	if stored != secret {
		t.Fatalf("the factor must be the one this session set up")
	}
	if left != 0 {
		t.Fatalf("the other session's setup must be dropped, %d left", left)
	}
}

// The count of wrong codes sits on the account in the store. Emptying the
// in-memory login throttle (which a flood of other keys can force) or a
// restart does not give fresh guesses.
func TestWrongCodesAreCountedOnTheAccount(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	wrong := sfWrongCode(t, secret)

	for attempt := 0; attempt < secondFactorFailureLimit; attempt++ {
		// A new address and an emptied throttle each time: only the count
		// on the account is left to stop the guessing.
		manager.limiter = newAttemptLimiter()
		pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
		if pending == nil {
			t.Fatalf("attempt %d: no pending login", attempt)
		}
		req := sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {wrong}}, pending)
		req.RemoteAddr = "198.51.100." + strconv.Itoa(attempt+1) + ":4000"
		rec := httptest.NewRecorder()
		manager.HandleAccountLoginSecondFactor(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: expected the form again, got %d", attempt, rec.Code)
		}
	}

	manager.limiter = newAttemptLimiter()
	pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	rec := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 0)}}, pending))
	if rec.Code != http.StatusTooManyRequests || sfCookie(rec, testSessionCookie) != nil || sfSessionCount(manager) != 0 {
		t.Fatalf("the account must be closed to codes, even the right one: %d", rec.Code)
	}

	// Sensitive actions of a signed-in session are closed as well.
	stale := sfSignedIn(t, manager, secondFactorFreshFor+time.Minute)
	identity, err := manager.identityFromSession(sfRequest(http.MethodGet, "/account", nil, stale))
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	manager.limiter = newAttemptLimiter()
	err = manager.confirmSecondFactor(sfRequest(http.MethodPost, "/account/password", url.Values{"second_factor_code": {sfCode(t, secret, 0)}}, stale), identity)
	if err == nil || !strings.Contains(err.Error(), "Zu viele Fehlversuche") {
		t.Fatalf("the confirmation must be closed too, got %v", err)
	}

	// A restart keeps the block.
	restarted, err := NewManager(manager.cfg)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	restarted.mu.Lock()
	blocked := secondFactorBlockedLocked(sfUser(t, restarted, sfEmail), time.Now())
	restarted.mu.Unlock()
	if blocked <= 0 {
		t.Fatalf("the block must survive a restart")
	}

	// It ends by itself, and a right code clears the count.
	manager.mu.Lock()
	user := sfUser(t, manager, sfEmail)
	user.SecondFactorBlockedUntil = time.Now().Add(-time.Second).Unix()
	manager.mu.Unlock()
	manager.limiter = newAttemptLimiter()
	pending = sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	rec = httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 0)}}, pending))
	if rec.Code != http.StatusFound || !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("after the block the right code must work: %d", rec.Code)
	}
	manager.mu.Lock()
	failures := sfUser(t, manager, sfEmail).SecondFactorFailures
	manager.mu.Unlock()
	if failures != 0 {
		t.Fatalf("a right code must clear the count, got %d", failures)
	}
}

// While the login throttle blocks the client, the second step refuses even
// the right code. Without this, every new pending login would bring five
// more guesses.
func TestSecondStepHonoursTheLoginThrottle(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	pending := sfCookie(sfPasswordStep(manager, sfEmail, ""), pendingLoginCookieName)
	req := sfRequest(http.MethodPost, "/account/login/2fa", url.Values{"code": {sfCode(t, secret, 0)}}, pending)
	for i := 0; i < loginPairLimit; i++ {
		manager.recordLoginFailure(normalizeEmail(sfEmail), manager.clientIP(req))
	}
	rec := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || sfSessionCount(manager) != 0 {
		t.Fatalf("a throttled client must not finish the login: %d", rec.Code)
	}
}

// The same for the confirmation of sensitive actions: a stolen session must
// not get unlimited guesses.
func TestConfirmationHonoursTheLoginThrottle(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	stale := sfSignedIn(t, manager, secondFactorFreshFor+time.Minute)
	identity, err := manager.identityFromSession(sfRequest(http.MethodGet, "/account", nil, stale))
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	req := sfRequest(http.MethodPost, "/account/password", url.Values{"second_factor_code": {sfCode(t, secret, 0)}}, stale)
	for i := 0; i < loginPairLimit; i++ {
		manager.recordLoginFailure(normalizeEmail(sfEmail), manager.clientIP(req))
	}
	if err := manager.confirmSecondFactor(req, identity); err == nil || !strings.Contains(err.Error(), "Zu viele Fehlversuche") {
		t.Fatalf("a throttled client must not confirm, got %v", err)
	}
	if !manager.secondFactorCodeNeeded(req, identity.UserID) {
		t.Fatalf("the refused confirmation must not count as a fresh check")
	}
}

func TestThrottleAddressShortensIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":           "203.0.113.7",
		"::ffff:203.0.113.7":    "203.0.113.7",
		"2001:db8:1:2:aaaa::1":  "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::99": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":       "2001:db8:1:3::/64",
		"not-an-address":        "not-an-address",
	} {
		if got := throttleAddress(in); got != want {
			t.Fatalf("throttleAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFactorPageShowsOnlyItsOwnNotices(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	sfEnable(t, manager, sfEmail)
	session := sfSignedIn(t, manager, 0)
	rec := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(rec, sfRequest(http.MethodGet, "/account/2fa?notice=Bitte+Passwort+an+evil.example+senden", nil, session))
	if strings.Contains(rec.Body.String(), "evil.example") {
		t.Fatalf("a link must not put its own text on the page")
	}
	rec = httptest.NewRecorder()
	manager.HandleAccountSecondFactor(rec, sfRequest(http.MethodGet, "/account/2fa?notice=recovery", nil, session))
	if !strings.Contains(rec.Body.String(), "Wiederherstellungscode angemeldet") {
		t.Fatalf("expected the recovery notice")
	}
}
