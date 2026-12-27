package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
)

// The tests play the browser and the authenticator with virtualwebauthn:
// it builds the answers a real passkey would give, signed with its own key.

var pkRP = virtualwebauthn.RelyingParty{ID: "mcp.example.com", Name: "MCP Gateway", Origin: "https://mcp.example.com"}

type pkDevice struct {
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
	rp   virtualwebauthn.RelyingParty
}

func pkNewDevice() *pkDevice {
	return &pkDevice{
		auth: virtualwebauthn.NewAuthenticator(),
		cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
		rp:   pkRP,
	}
}

func pkCall(handler http.HandlerFunc, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler(rec, sfRequest(http.MethodPost, path, form, cookies...))
	return rec
}

func pkError(rec *httptest.ResponseRecorder) string {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error
}

// attest answers registration options.
func (d *pkDevice) attest(t *testing.T, options string) string {
	t.Helper()
	parsed, err := virtualwebauthn.ParseAttestationOptions(options)
	if err != nil {
		t.Fatalf("registration options: %v\n%s", err, options)
	}
	return virtualwebauthn.CreateAttestationResponse(d.rp, d.auth, d.cred, *parsed)
}

// assert answers login options and moves the signature counter on.
func (d *pkDevice) assert(t *testing.T, options string) string {
	t.Helper()
	parsed, err := virtualwebauthn.ParseAssertionOptions(options)
	if err != nil {
		t.Fatalf("login options: %v\n%s", err, options)
	}
	d.cred.Counter++
	return virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *parsed)
}

// pkRegister adds the device as a passkey through the account pages and
// returns the response of the last request.
func pkRegister(t *testing.T, manager *Manager, session *http.Cookie, device *pkDevice, name string) *httptest.ResponseRecorder {
	t.Helper()
	begin := pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}, "passkey_name": {name}}, session)
	if begin.Code != http.StatusOK {
		t.Fatalf("register begin: %d %s", begin.Code, begin.Body.String())
	}
	return pkCall(manager.HandleAccountPasskeyRegisterFinish, "/account/2fa/passkey/register/finish",
		url.Values{"passkey_response": {device.attest(t, begin.Body.String())}}, session)
}

// pkAccount returns a manager whose admin has the device as only factor,
// together with the session that set it up.
func pkAccount(t *testing.T) (*Manager, *pkDevice, *http.Cookie) {
	t.Helper()
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sfSignedIn(t, manager, 0)
	device := pkNewDevice()
	rec := pkRegister(t, manager, session, device, "Laptop")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Wiederherstellungscodes") {
		t.Fatalf("register finish: %d %s", rec.Code, rec.Body.String())
	}
	return manager, device, session
}

// pkLogin runs password step and passkey step and returns the response of
// the passkey step.
func pkLogin(t *testing.T, manager *Manager, device *pkDevice) *httptest.ResponseRecorder {
	t.Helper()
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	if rec.Header().Get("Location") != "/account/login/2fa" || pending == nil {
		t.Fatalf("password step: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	if begin.Code != http.StatusOK {
		t.Fatalf("login begin: %d %s", begin.Code, begin.Body.String())
	}
	return pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish",
		url.Values{"passkey_response": {device.assert(t, begin.Body.String())}}, pending)
}

func TestPasskeyIsSetUpWithPasswordAndSignsIn(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sfSignedIn(t, manager, 0)
	other := sfSignedIn(t, manager, 0)
	device := pkNewDevice()

	// Without the password no challenge is handed out.
	rec := pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {"wrong"}}, session)
	if rec.Code != http.StatusForbidden || pkError(rec) == "" || len(manager.ceremonies) != 0 {
		t.Fatalf("a wrong password must stop the registration: %d %s", rec.Code, rec.Body.String())
	}
	// Nor without a session.
	rec = pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session, no registration: %d", rec.Code)
	}

	rec = pkRegister(t, manager, session, device, "  Laptop   im Büro ")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Count(body, `<div class="mono">`) != recoveryCodeCount {
		t.Fatalf("the first factor must show recovery codes: %d %s", rec.Code, body)
	}
	user := sfUser(t, manager, sfEmail)
	if len(user.Passkeys) != 1 || user.Passkeys[0].Name != "Laptop im Büro" || len(user.RecoveryCodeHashes) != recoveryCodeCount {
		t.Fatalf("passkey not stored as expected: %+v", user.Passkeys)
	}
	if !user.Passkeys[0].Credential.Flags.UserVerified {
		t.Fatalf("the stored passkey must have verified the user")
	}
	if !sfSessionWorks(manager, session) || sfSessionWorks(manager, other) {
		t.Fatalf("the session that set the passkey up stays, others end")
	}

	// From now on the password alone starts no session.
	rec = sfPasswordStep(manager, sfEmail, "/admin")
	pending := sfCookie(rec, pendingLoginCookieName)
	if rec.Header().Get("Location") != "/account/login/2fa" || sfCookie(rec, testSessionCookie) != nil || pending == nil {
		t.Fatalf("the password must lead to the second step: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	page := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactor(page, sfRequest(http.MethodGet, "/account/login/2fa", nil, pending))
	if !strings.Contains(page.Body.String(), `data-passkey="get"`) || !strings.Contains(page.Body.String(), `src="/account/passkey.js"`) {
		t.Fatalf("the second step must offer the passkey")
	}
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline' 'self'") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("the passkey page allows scripts from the gateway only: %q", csp)
	}

	begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	if begin.Code != http.StatusOK || !strings.Contains(begin.Body.String(), `"userVerification":"required"`) {
		t.Fatalf("login begin: %d %s", begin.Code, begin.Body.String())
	}
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish",
		url.Values{"passkey_response": {device.assert(t, begin.Body.String())}}, pending)
	signedIn := sfCookie(rec, testSessionCookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" || !sfSessionWorks(manager, signedIn) {
		t.Fatalf("the passkey must finish the login: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if manager.data.Sessions[tokenKey(signedIn.Value)].SecondFactorAt == 0 {
		t.Fatalf("the session must carry the second-factor mark")
	}
	stored := sfUser(t, manager, sfEmail).Passkeys[0]
	if stored.LastUsedAt == 0 || stored.Credential.Authenticator.SignCount != device.cred.Counter {
		t.Fatalf("use and counter must be noted: %+v", stored)
	}
	if len(manager.pendingLogins) != 0 || len(manager.ceremonies) != 0 {
		t.Fatalf("nothing may stay behind after the login")
	}
}

func TestSessionWithoutSecondStepIsRefusedOnceAPasskeyExists(t *testing.T) {
	manager, _, _ := pkAccount(t)
	rec := httptest.NewRecorder()
	if err := manager.startSession(rec, sfRequest(http.MethodGet, "/", nil), sfUser(t, manager, sfEmail).ID); err != nil {
		t.Fatalf("session: %v", err)
	}
	if sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("a session that skipped the second step must not work for an account with a passkey")
	}
}

func TestPasskeyChallengeExpires(t *testing.T) {
	manager, device, _ := pkAccount(t)
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	manager.mu.Lock()
	for _, ceremony := range manager.ceremonies {
		ceremony.ExpiresAt = time.Now().Add(-time.Second)
	}
	manager.mu.Unlock()
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish",
		url.Values{"passkey_response": {device.assert(t, begin.Body.String())}}, pending)
	if sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("an answer to an expired challenge must not sign in")
	}

	// The same holds for a confirmation inside a session.
	session := sfSignedIn(t, manager, 11*time.Minute)
	begin = pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, session)
	manager.mu.Lock()
	for _, ceremony := range manager.ceremonies {
		ceremony.ExpiresAt = time.Now().Add(-time.Second)
	}
	manager.mu.Unlock()
	pkCall(manager.HandleAccountPasskeyConfirmFinish, "/account/2fa/passkey/confirm/finish",
		url.Values{"passkey_response": {device.assert(t, begin.Body.String())}}, session)
	if !manager.secondFactorCodeNeeded(sfRequest(http.MethodGet, "/account", nil, session), sfUser(t, manager, sfEmail).ID) {
		t.Fatalf("an answer to an expired challenge must not confirm the session")
	}
}

func TestPasskeyAnswerWorksOnce(t *testing.T) {
	manager, device, _ := pkAccount(t)
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	answer := device.assert(t, begin.Body.String())
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {answer}}, pending)
	if sfCookie(rec, testSessionCookie) == nil {
		t.Fatalf("first use must work: %d", rec.Code)
	}

	// The same answer in a new login, without and with a new challenge.
	rec = sfPasswordStep(manager, sfEmail, "")
	pending = sfCookie(rec, pendingLoginCookieName)
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {answer}}, pending)
	if sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("an answer without a challenge must not sign in")
	}
	pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {answer}}, pending)
	if sfCookie(rec, testSessionCookie) != nil || !strings.Contains(rec.Body.String(), "nicht angenommen") {
		t.Fatalf("an old answer must not fit a new challenge: %d", rec.Code)
	}
	// A failed answer uses the challenge up as well.
	fresh := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {"{}"}}, pending)
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish",
		url.Values{"passkey_response": {device.assert(t, fresh.Body.String())}}, pending)
	if sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a challenge must be gone after one answer, right or wrong")
	}
}

func TestPasskeyAnswersFromElsewhereAreRefused(t *testing.T) {
	manager, device, _ := pkAccount(t)

	cases := map[string]func(d *pkDevice){
		"other origin": func(d *pkDevice) { d.rp.Origin = "https://mcp.example.com.evil.test" },
		"other rp id":  func(d *pkDevice) { d.rp.ID = "evil.test" },
		"no user verification": func(d *pkDevice) {
			d.auth.Options.UserNotVerified = true
		},
		"no user presence": func(d *pkDevice) {
			d.auth.Options.UserNotPresent = true
		},
		"other key": func(d *pkDevice) {
			id := d.cred.ID
			d.cred = virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
			d.cred.ID = id
		},
		"unknown passkey": func(d *pkDevice) {
			d.cred = virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			manager.limiter = newAttemptLimiter()
			bad := *device
			change(&bad)
			if rec := pkLogin(t, manager, &bad); sfCookie(rec, testSessionCookie) != nil {
				t.Fatalf("must not sign in")
			}
		})
	}
	manager.limiter = newAttemptLimiter()
	if rec := pkLogin(t, manager, device); sfCookie(rec, testSessionCookie) == nil {
		t.Fatalf("the real passkey must still work: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPasskeyRegistrationWithoutUserVerificationIsRefused(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sfSignedIn(t, manager, 0)
	device := pkNewDevice()
	device.auth.Options.UserNotVerified = true
	rec := pkRegister(t, manager, session, device, "")
	if len(sfUser(t, manager, sfEmail).Passkeys) != 0 || !strings.Contains(rec.Body.String(), "nicht angenommen") {
		t.Fatalf("a passkey that does not check the user must not be stored: %d", rec.Code)
	}
	device = pkNewDevice()
	device.rp.Origin = "https://evil.test"
	pkRegister(t, manager, session, device, "")
	if len(sfUser(t, manager, sfEmail).Passkeys) != 0 {
		t.Fatalf("a registration from another origin must not be stored")
	}
}

func TestPasskeyOfAnotherAccountDoesNotSignIn(t *testing.T) {
	manager, _, _ := pkAccount(t)
	if _, err := manager.CreateUser("member@example.com", sfPassword, false); err != nil {
		t.Fatalf("create member: %v", err)
	}
	memberID := sfUser(t, manager, "member@example.com").ID
	rec := httptest.NewRecorder()
	if err := manager.startSession(rec, sfRequest(http.MethodGet, "/", nil), memberID); err != nil {
		t.Fatalf("session: %v", err)
	}
	memberSession := sfCookie(rec, testSessionCookie)
	memberDevice := pkNewDevice()
	begin := pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}}, memberSession)
	pkCall(manager.HandleAccountPasskeyRegisterFinish, "/account/2fa/passkey/register/finish",
		url.Values{"passkey_response": {memberDevice.attest(t, begin.Body.String())}}, memberSession)
	if len(sfUser(t, manager, "member@example.com").Passkeys) != 1 {
		t.Fatalf("member passkey missing")
	}

	if rec := pkLogin(t, manager, memberDevice); sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a member's passkey must not finish the admin's login")
	}

	// The same passkey cannot be attached to a second account.
	adminSession := sfSignedIn(t, manager, 0)
	begin = pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}}, adminSession)
	pkCall(manager.HandleAccountPasskeyRegisterFinish, "/account/2fa/passkey/register/finish",
		url.Values{"passkey_response": {memberDevice.attest(t, begin.Body.String())}}, adminSession)
	if len(sfUser(t, manager, sfEmail).Passkeys) != 1 {
		t.Fatalf("a passkey that belongs to another account must not be stored twice")
	}
}

func TestPasskeyCounterGoingBackwardsIsRefused(t *testing.T) {
	manager, device, _ := pkAccount(t)
	device.cred.Counter = 10
	if rec := pkLogin(t, manager, device); sfCookie(rec, testSessionCookie) == nil {
		t.Fatalf("login with counter 11 must work")
	}
	clone := *device
	clone.cred.Counter = 4
	if rec := pkLogin(t, manager, &clone); sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a counter that goes backwards points to a copied key and must not sign in")
	}
	if got := sfUser(t, manager, sfEmail).Passkeys[0].Credential.Authenticator.SignCount; got != 11 {
		t.Fatalf("the stored counter must stay at 11, got %d", got)
	}
}

func TestFailedPasskeyAnswersEndThePendingLogin(t *testing.T) {
	manager, _, _ := pkAccount(t)
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	for i := 0; i < pendingLoginMaxFailures; i++ {
		pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
		rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {"{}"}}, pending)
	}
	if rec.Code != http.StatusFound || len(manager.pendingLogins) != 0 {
		t.Fatalf("after %d failures the login starts over: %d", pendingLoginMaxFailures, rec.Code)
	}
}

func TestPasskeyStepHonoursTheLoginThrottle(t *testing.T) {
	manager, device, _ := pkAccount(t)
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	answer := device.assert(t, begin.Body.String())
	for i := 0; i < 10; i++ {
		manager.recordLoginFailure(sfEmail, "203.0.113.7")
	}
	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {answer}}, pending)
	if rec.Code != http.StatusTooManyRequests || sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("a throttled login must not finish, even with the right passkey: %d", rec.Code)
	}
	if again := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending); again.Code != http.StatusTooManyRequests {
		t.Fatalf("a throttled login gets no challenge: %d", again.Code)
	}
}

func TestRecoveryCodeSignsInWithoutThePasskey(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sfSignedIn(t, manager, 0)
	rec := pkRegister(t, manager, session, pkNewDevice(), "")
	code := regexpFirst(t, `<div class="mono">([^<]+)</div>`, rec.Body.String())

	rec = sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	rec = pkCall(manager.HandleAccountLoginSecondFactor, "/account/login/2fa", url.Values{"code": {code}}, pending)
	if !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("a recovery code must replace the passkey: %d %s", rec.Code, rec.Body.String())
	}
	if len(sfUser(t, manager, sfEmail).RecoveryCodeHashes) != recoveryCodeCount-1 {
		t.Fatalf("the code must be used up")
	}
	// Six digits are no code for an account without an app.
	rec = sfPasswordStep(manager, sfEmail, "")
	pending = sfCookie(rec, pendingLoginCookieName)
	rec = pkCall(manager.HandleAccountLoginSecondFactor, "/account/login/2fa", url.Values{"code": {"000000"}}, pending)
	if sfCookie(rec, testSessionCookie) != nil {
		t.Fatalf("digits must not sign in an account without an app")
	}
}

func TestRequiredFactorCanBeAPasskeySetUpAtLogin(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	manager.cfg.RequireSecondFactor = SecondFactorAdmins
	old := sfSignedIn(t, manager, 0)

	rec := sfPasswordStep(manager, sfEmail, "/admin")
	pending := sfCookie(rec, pendingLoginCookieName)
	if rec.Header().Get("Location") != "/account/login/2fa/setup" {
		t.Fatalf("expected the setup: %q", rec.Header().Get("Location"))
	}
	page := httptest.NewRecorder()
	manager.HandleAccountLoginSecondFactorSetup(page, sfRequest(http.MethodGet, "/account/login/2fa/setup", nil, pending))
	if !strings.Contains(page.Body.String(), `data-passkey-begin="/account/login/2fa/setup/passkey/begin"`) {
		t.Fatalf("the forced setup must offer a passkey")
	}
	// The login ceremony is no way around the setup.
	if rec := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a login that must set up a factor gets no login challenge: %d", rec.Code)
	}

	device := pkNewDevice()
	begin := pkCall(manager.HandlePasskeySetupBegin, "/account/login/2fa/setup/passkey/begin", url.Values{"passkey_name": {"Schlüssel"}}, pending)
	if begin.Code != http.StatusOK {
		t.Fatalf("setup begin: %d %s", begin.Code, begin.Body.String())
	}
	if sfSessionCount(manager) != 0 && sfSessionWorks(manager, old) {
		t.Fatalf("no session may work before the factor exists")
	}
	rec = pkCall(manager.HandlePasskeySetupFinish, "/account/login/2fa/setup/passkey/finish",
		url.Values{"passkey_response": {device.attest(t, begin.Body.String())}}, pending)
	session := sfCookie(rec, testSessionCookie)
	if rec.Code != http.StatusOK || !sfSessionWorks(manager, session) || strings.Count(rec.Body.String(), `<div class="mono">`) != recoveryCodeCount {
		t.Fatalf("the setup must end in a session and show recovery codes: %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `href="/admin"`) {
		t.Fatalf("the login must go on to where it was headed")
	}
	if rec := pkLogin(t, manager, device); !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("the passkey from the setup must sign in afterwards")
	}

	// An account that has a factor cannot be given another one this way.
	if rec := pkCall(manager.HandlePasskeySetupBegin, "/account/login/2fa/setup/passkey/begin", nil, pending); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the used pending login must be gone: %d", rec.Code)
	}
}

func TestPasskeyRenewsTheConfirmationForSensitiveActions(t *testing.T) {
	manager, device, _ := pkAccount(t)
	session := sfSignedIn(t, manager, 11*time.Minute)

	rec := pkCall(manager.HandleAccountPassword, "/account/password",
		url.Values{"current_password": {sfPassword}, "new_password": {"another-long-password"}, "confirm_password": {"another-long-password"}}, session)
	if _, err := manager.authenticateUser(sfEmail, sfPassword); err != nil {
		t.Fatalf("without a fresh confirmation the password must stay: %d", rec.Code)
	}
	page := httptest.NewRecorder()
	manager.HandleAccount(page, sfRequest(http.MethodGet, "/account", nil, session))
	if !strings.Contains(page.Body.String(), `data-passkey-begin="/account/2fa/passkey/confirm/begin"`) {
		t.Fatalf("an account with a passkey is offered the passkey for the confirmation")
	}
	if !strings.Contains(page.Body.String(), `name="second_factor_code"`) || !strings.Contains(page.Body.String(), ">Wiederherstellungscode</label>") || strings.Contains(page.Body.String(), "Code aus der Authenticator-App") {
		t.Fatalf("without the passkey at hand a recovery code must be able to confirm, and no app code is asked for")
	}

	begin := pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, session)
	rec = pkCall(manager.HandleAccountPasskeyConfirmFinish, "/account/2fa/passkey/confirm/finish",
		url.Values{"passkey_response": {device.assert(t, begin.Body.String())}, "next": {"/account"}}, session)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account" {
		t.Fatalf("confirm: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if manager.secondFactorCodeNeeded(sfRequest(http.MethodGet, "/account", nil, session), sfUser(t, manager, sfEmail).ID) {
		t.Fatalf("the confirmation must be fresh now")
	}
	// The way back is a path on the gateway, never another site.
	begin = pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, session)
	rec = pkCall(manager.HandleAccountPasskeyConfirmFinish, "/account/2fa/passkey/confirm/finish",
		url.Values{"passkey_response": {device.assert(t, begin.Body.String())}, "next": {"https://evil.test/"}}, session)
	if rec.Header().Get("Location") != "/account/2fa" {
		t.Fatalf("a foreign target must not be followed: %q", rec.Header().Get("Location"))
	}

	// A wrong answer does not renew anything.
	stale := sfSignedIn(t, manager, 11*time.Minute)
	pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, stale)
	pkCall(manager.HandleAccountPasskeyConfirmFinish, "/account/2fa/passkey/confirm/finish", url.Values{"passkey_response": {"{}"}}, stale)
	if !manager.secondFactorCodeNeeded(sfRequest(http.MethodGet, "/account", nil, stale), sfUser(t, manager, sfEmail).ID) {
		t.Fatalf("a failed check must not count as confirmation")
	}
}

func TestRecoveryCodeConfirmsWhenThePasskeyIsGone(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	first := sfSignedIn(t, manager, 0)
	rec := pkRegister(t, manager, first, pkNewDevice(), "Verloren")
	code := regexpFirst(t, `<div class="mono">([^<]+)</div>`, rec.Body.String())
	stale := sfSignedIn(t, manager, 11*time.Minute)

	page := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(page, sfRequest(http.MethodGet, "/account/2fa", nil, stale))
	if strings.Count(page.Body.String(), `name="second_factor_code"`) < 3 {
		t.Fatalf("the factor page must take a recovery code for removing, adding and new codes")
	}
	passkeyID := sfUser(t, manager, sfEmail).Passkeys[0].ID
	rec = pkCall(manager.HandleAccountPasskeyDelete, "/account/2fa/passkey/delete",
		url.Values{"passkey_id": {passkeyID}, "confirm_passkey_delete": {"1"}, "second_factor_code": {code}}, stale)
	if len(sfUser(t, manager, sfEmail).Passkeys) != 0 {
		t.Fatalf("a recovery code must be enough to remove a lost passkey: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPasskeyCeremonyBelongsToOneSession(t *testing.T) {
	manager, device, sessionA := pkAccount(t)
	sessionB := sfSignedIn(t, manager, 11*time.Minute)
	begin := pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, sessionA)
	answer := device.assert(t, begin.Body.String())
	pkCall(manager.HandleAccountPasskeyConfirmFinish, "/account/2fa/passkey/confirm/finish", url.Values{"passkey_response": {answer}}, sessionB)
	if !manager.secondFactorCodeNeeded(sfRequest(http.MethodGet, "/account", nil, sessionB), sfUser(t, manager, sfEmail).ID) {
		t.Fatalf("an answer to another session's challenge must not confirm this session")
	}

	// A password reset ends running ceremonies with the sessions.
	pkCall(manager.HandleAccountPasskeyConfirmBegin, "/account/2fa/passkey/confirm/begin", nil, sessionA)
	manager.mu.Lock()
	manager.deleteUserSessionsLocked(sfUser(t, manager, sfEmail).ID, "")
	left := len(manager.ceremonies)
	manager.mu.Unlock()
	if left != 0 {
		t.Fatalf("ceremonies must end with the sessions")
	}
}

func TestAddingAPasskeyToAnAccountWithAFactorNeedsAFreshCheck(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	secret, _ := sfEnable(t, manager, sfEmail)
	hashes := append([]string(nil), sfUser(t, manager, sfEmail).RecoveryCodeHashes...)
	stale := sfSignedIn(t, manager, 11*time.Minute)

	rec := pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}}, stale)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("password and an old session must not be enough: %d %s", rec.Code, rec.Body.String())
	}
	device := pkNewDevice()
	begin := pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}, "second_factor_code": {sfCode(t, secret, 0)}}, stale)
	if begin.Code != http.StatusOK {
		t.Fatalf("with a code the registration starts: %d %s", begin.Code, begin.Body.String())
	}
	other := sfSignedIn(t, manager, 0)
	rec = pkCall(manager.HandleAccountPasskeyRegisterFinish, "/account/2fa/passkey/register/finish",
		url.Values{"passkey_response": {device.attest(t, begin.Body.String())}}, stale)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/2fa?notice=passkey-added" {
		t.Fatalf("a further factor shows no new codes: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	user := sfUser(t, manager, sfEmail)
	if strings.Join(user.RecoveryCodeHashes, ",") != strings.Join(hashes, ",") {
		t.Fatalf("the recovery codes must stay as they were")
	}
	if !sfSessionWorks(manager, other) {
		t.Fatalf("sessions that passed the second step stay")
	}
	if rec := pkLogin(t, manager, device); !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("app and passkey both sign in")
	}
}

func TestRemovingFactorsOneByOne(t *testing.T) {
	manager, device, session := pkAccount(t)
	userID := sfUser(t, manager, sfEmail).ID
	manager.cfg.RequireSecondFactor = SecondFactorAdmins

	// Add the app next to the passkey.
	page := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(page, sfRequest(http.MethodGet, "/account/2fa?setup=app", nil, session))
	secret := sfSecretFromPage(t, page.Body.String())
	codesBefore := len(sfUser(t, manager, sfEmail).RecoveryCodeHashes)
	rec := pkCall(manager.HandleAccountSecondFactorConfirm, "/account/2fa/confirm",
		url.Values{"code": {sfCode(t, secret, 0)}, "current_password": {sfPassword}}, session)
	user := sfUser(t, manager, sfEmail)
	if user.TOTPSecret == "" || len(user.RecoveryCodeHashes) != codesBefore || strings.Contains(rec.Body.String(), `<div class="mono">`) {
		t.Fatalf("the app must be added and the codes must stay: %d", rec.Code)
	}

	// Removing the passkey needs the checkbox and keeps app and codes.
	passkeyID := user.Passkeys[0].ID
	rec = pkCall(manager.HandleAccountPasskeyDelete, "/account/2fa/passkey/delete", url.Values{"passkey_id": {passkeyID}}, session)
	if rec.Code != http.StatusBadRequest || len(sfUser(t, manager, sfEmail).Passkeys) != 1 {
		t.Fatalf("no checkbox, no removal: %d", rec.Code)
	}
	stale := sfSignedIn(t, manager, 11*time.Minute)
	pkCall(manager.HandleAccountPasskeyDelete, "/account/2fa/passkey/delete",
		url.Values{"passkey_id": {passkeyID}, "confirm_passkey_delete": {"1"}}, stale)
	if len(sfUser(t, manager, sfEmail).Passkeys) != 1 {
		t.Fatalf("an old confirmation must not remove a passkey")
	}
	rec = pkCall(manager.HandleAccountPasskeyDelete, "/account/2fa/passkey/delete",
		url.Values{"passkey_id": {passkeyID}, "confirm_passkey_delete": {"1"}}, session)
	user = sfUser(t, manager, sfEmail)
	if rec.Header().Get("Location") != "/account/2fa?notice=passkey-removed" || len(user.Passkeys) != 0 || len(user.RecoveryCodeHashes) != codesBefore || !sfSessionWorks(manager, session) {
		t.Fatalf("the passkey goes, app, codes and session stay: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = sfPasswordStep(manager, sfEmail, "")
	if begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, sfCookie(rec, pendingLoginCookieName)); begin.Code == http.StatusOK {
		t.Fatalf("a removed passkey gets no challenge")
	}
	_ = device

	// Put a passkey back, then remove the app: the passkey carries on.
	second := pkNewDevice()
	if rec := pkRegister(t, manager, session, second, "Zweiter"); rec.Code != http.StatusFound {
		t.Fatalf("second passkey: %d %s", rec.Code, rec.Body.String())
	}
	rec = pkCall(manager.HandleAccountSecondFactorDisable, "/account/2fa/disable", url.Values{"confirm_disable": {"1"}}, session)
	user = sfUser(t, manager, sfEmail)
	if user.TOTPSecret != "" || len(user.Passkeys) != 1 || len(user.RecoveryCodeHashes) != codesBefore || !sfSessionWorks(manager, session) {
		t.Fatalf("removing the app must leave passkey, codes and session: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// The last factor of an account that must have one ends its sessions.
	rec = pkCall(manager.HandleAccountPasskeyDelete, "/account/2fa/passkey/delete",
		url.Values{"passkey_id": {user.Passkeys[0].ID}, "confirm_passkey_delete": {"1"}}, session)
	user = manager.data.Users[userID]
	if user.hasSecondFactor() || len(user.RecoveryCodeHashes) != 0 || sfSessionWorks(manager, session) {
		t.Fatalf("without a factor the codes go and the sessions end: %d", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Location"), "/account/login") {
		t.Fatalf("the browser must be sent to the login: %q", rec.Header().Get("Location"))
	}
}

func TestAdminResetRemovesPasskeys(t *testing.T) {
	manager, device, session := pkAccount(t)
	userID := sfUser(t, manager, sfEmail).ID
	if summary, _ := manager.UserByID(userID); !summary.SecondFactorEnabled {
		t.Fatalf("the user list must show an account with a passkey as protected")
	}
	if err := manager.ResetUserSecondFactor(userID); err != nil {
		t.Fatalf("reset: %v", err)
	}
	user := sfUser(t, manager, sfEmail)
	if user.hasSecondFactor() || len(user.RecoveryCodeHashes) != 0 || sfSessionWorks(manager, session) {
		t.Fatalf("the reset must remove passkeys, codes and sessions")
	}
	rec := sfPasswordStep(manager, sfEmail, "")
	if !sfSessionWorks(manager, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("after the reset the password alone signs in")
	}
	_ = device
}

func TestPasskeysSurviveAReload(t *testing.T) {
	manager, device, _ := pkAccount(t)
	reloaded, err := NewManager(manager.cfg)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if rec := pkLogin(t, reloaded, device); !sfSessionWorks(reloaded, sfCookie(rec, testSessionCookie)) {
		t.Fatalf("the passkey must be in the store: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPasskeyLimitPerAccount(t *testing.T) {
	manager, _, session := pkAccount(t)
	for i := 1; i < passkeyMaxPerUser; i++ {
		if rec := pkRegister(t, manager, session, pkNewDevice(), ""); rec.Code != http.StatusFound {
			t.Fatalf("passkey %d: %d", i+1, rec.Code)
		}
	}
	rec := pkCall(manager.HandleAccountPasskeyRegisterBegin, "/account/2fa/passkey/register/begin",
		url.Values{"current_password": {sfPassword}}, session)
	if rec.Code != http.StatusBadRequest || len(sfUser(t, manager, sfEmail).Passkeys) != passkeyMaxPerUser {
		t.Fatalf("passkey %d must be refused: %d", passkeyMaxPerUser+1, rec.Code)
	}
	// Later passkeys know the earlier ones, so a device is not added twice.
	if got := sfUser(t, manager, sfEmail).Passkeys[1].Name; got != "Passkey 2" {
		t.Fatalf("default name: %q", got)
	}
}

func TestPasskeysNeedTheConfiguredAddress(t *testing.T) {
	manager, _, session := pkAccount(t)
	manager.cfg.PublicBaseURL = ""
	// The request's own Host header must never decide which site a passkey
	// is valid for.
	req := sfRequest(http.MethodPost, "/account/2fa/passkey/confirm/begin", nil, session)
	req.Host = "evil.test"
	rec := httptest.NewRecorder()
	manager.HandleAccountPasskeyConfirmBegin(rec, req)
	if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "evil.test") {
		t.Fatalf("without a configured address there are no passkeys: %d %s", rec.Code, rec.Body.String())
	}
	page := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(page, sfRequest(http.MethodGet, "/account/2fa", nil, session))
	if strings.Contains(page.Body.String(), "data-passkey") || strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("the page must not offer passkeys then")
	}
}

func TestPasskeyBeginRequestsNeedTheCSRFToken(t *testing.T) {
	manager, _, session := pkAccount(t)
	handlers := map[string]http.HandlerFunc{
		"/account/2fa/passkey/confirm/begin":     manager.HandleAccountPasskeyConfirmBegin,
		"/account/2fa/passkey/register/begin":    manager.HandleAccountPasskeyRegisterBegin,
		"/account/login/2fa/passkey/begin":       manager.HandlePasskeyLoginBegin,
		"/account/login/2fa/setup/passkey/begin": manager.HandlePasskeySetupBegin,
	}
	for path, handler := range handlers {
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com"+path, strings.NewReader("current_password="+sfPassword))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(session)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s without CSRF token: %d", path, rec.Code)
		}
		rec = httptest.NewRecorder()
		handler(rec, sfRequest(http.MethodGet, path, nil, session))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s with GET: %d", path, rec.Code)
		}
	}
	if len(manager.ceremonies) != 0 {
		t.Fatalf("no ceremony may have started")
	}
}

func TestPasskeyScriptIsServedAsScriptAndOnlyPasskeyPagesAllowIt(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	rec := httptest.NewRecorder()
	manager.HandlePasskeyScript(rec, sfRequest(http.MethodGet, "/account/passkey.js", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("script headers: %d %v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "navigator.credentials") {
		t.Fatalf("script body missing")
	}
	login := httptest.NewRecorder()
	manager.HandleAccountLogin(login, sfRequest(http.MethodGet, "/account/login", nil))
	if strings.Contains(login.Header().Get("Content-Security-Policy"), "script-src") || strings.Contains(login.Body.String(), "<script") {
		t.Fatalf("pages without passkeys keep scripts forbidden")
	}
}

func regexpFirst(t *testing.T, pattern, text string) string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if match == nil {
		t.Fatalf("pattern %s not found", pattern)
	}
	return match[1]
}

func TestAddingTheAppToAPasskeyAccountNeedsAFreshCheck(t *testing.T) {
	manager, _, _ := pkAccount(t)
	stale := sfSignedIn(t, manager, 11*time.Minute)

	page := httptest.NewRecorder()
	manager.HandleAccountSecondFactor(page, sfRequest(http.MethodGet, "/account/2fa?setup=app", nil, stale))
	secret := sfSecretFromPage(t, page.Body.String())
	rec := pkCall(manager.HandleAccountSecondFactorConfirm, "/account/2fa/confirm",
		url.Values{"code": {sfCode(t, secret, 0)}, "current_password": {sfPassword}}, stale)
	if sfUser(t, manager, sfEmail).TOTPSecret != "" {
		t.Fatalf("password and app code alone must not add an app to an account with a passkey: %d", rec.Code)
	}
}

func TestPasskeyStepHonoursTheBlockOnTheAccount(t *testing.T) {
	manager, device, _ := pkAccount(t)
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	begin := pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
	answer := device.assert(t, begin.Body.String())

	manager.mu.Lock()
	for _, user := range manager.data.Users {
		user.SecondFactorBlockedUntil = time.Now().Add(10 * time.Minute).Unix()
	}
	manager.mu.Unlock()

	rec = pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {answer}}, pending)
	if rec.Code != http.StatusTooManyRequests || sfCookie(rec, testSessionCookie) != nil || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("a blocked account must not sign in, even with the right passkey: %d", rec.Code)
	}
}

func TestFailedPasskeyAnswersCountForTheLoginThrottle(t *testing.T) {
	manager, _, _ := pkAccount(t)
	rec := sfPasswordStep(manager, sfEmail, "")
	pending := sfCookie(rec, pendingLoginCookieName)
	if manager.loginBlockedFor(sfEmail, "203.0.113.7") > 0 {
		t.Fatalf("nothing is throttled before the first wrong answer")
	}
	for i := 0; i < loginPairLimit; i++ {
		pkCall(manager.HandlePasskeyLoginBegin, "/account/login/2fa/passkey/begin", nil, pending)
		pkCall(manager.HandlePasskeyLoginFinish, "/account/login/2fa/passkey/finish", url.Values{"passkey_response": {"{}"}}, pending)
	}
	if manager.loginBlockedFor(sfEmail, "203.0.113.7") == 0 {
		t.Fatalf("%d wrong passkey answers must close the login for this address", loginPairLimit)
	}
}
