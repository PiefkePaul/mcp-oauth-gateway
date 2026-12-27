package auth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"
)

// Second factor: time-based one-time codes (TOTP, RFC 6238) from an
// authenticator app, plus one-time recovery codes.
//
// A browser login with a second factor has two steps. The password step ends
// in a short-lived pending login, kept in memory and named by a cookie. Only
// the second step turns it into a session. A user who must have a second
// factor but has none yet sets it up in that second step, so there is never a
// session for such an account without a factor.

const (
	// SecondFactorOff, SecondFactorAdmins and SecondFactorAll are the values
	// of Config.RequireSecondFactor.
	SecondFactorOff    = "off"
	SecondFactorAdmins = "admins"
	SecondFactorAll    = "all"

	pendingLoginCookieName  = "mcp_gateway_2fa"
	pendingLoginCookiePath  = "/account/login"
	pendingLoginTTL         = 5 * time.Minute
	pendingLoginMaxFailures = 5
	enrollmentTTL           = 15 * time.Minute

	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSecretBytes   = 20

	recoveryCodeCount = 10
	recoveryCodeChars = 10

	// secondFactorFreshFor is how long after a second-factor check a session
	// may change the password, the factors or create tokens without being
	// asked for a code again.
	secondFactorFreshFor = 10 * time.Minute

	// Wrong codes per account, from anywhere. Only someone who already has
	// the password or a session gets to try a code at all, so this limit can
	// be tight without letting strangers lock an account.
	secondFactorFailureLimit  = 10
	secondFactorFailureWindow = 15 * time.Minute
	secondFactorFailureBlock  = 15 * time.Minute
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ValidSecondFactorMode reports whether mode is a known value for
// Config.RequireSecondFactor. The empty string counts as "off".
func ValidSecondFactorMode(mode string) bool {
	switch mode {
	case "", SecondFactorOff, SecondFactorAdmins, SecondFactorAll:
		return true
	}
	return false
}

// pendingLogin is a login whose password step is done and whose second step
// is not.
type pendingLogin struct {
	UserID    string
	Next      string
	ExpiresAt time.Time
	Failures  int
	// EnrollSecret is set when the user has to set up a second factor
	// before getting a session.
	EnrollSecret string
}

// pendingEnrollment is a second factor a signed-in user is setting up and
// has not confirmed with a code yet.
// It belongs to the session that started it: another session of the same
// account neither sees the secret nor can confirm it.
type pendingEnrollment struct {
	UserID    string
	Secret    string
	ExpiresAt time.Time
}

func newTOTPSecret() string {
	raw, err := base64.RawURLEncoding.DecodeString(randomToken(totpSecretBytes))
	if err != nil {
		panic(err)
	}
	return totpEncoding.EncodeToString(raw)
}

// totpCodeForStep returns the code for one 30-second step (RFC 6238 with
// HMAC-SHA1 and 6 digits, the variant every authenticator app supports).
func totpCodeForStep(secret string, step int64) (string, error) {
	key, err := totpEncoding.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("invalid TOTP secret")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000), nil
}

func totpStep(at time.Time) int64 {
	return at.Unix() / totpPeriodSeconds
}

// matchTOTP looks for code in the steps around now (one step of clock drift
// either way) and returns the step it belongs to. Steps up to lastStep are
// skipped, so a code works once.
func matchTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	current := totpStep(now)
	matched := int64(0)
	found := false
	for step := current - 1; step <= current+1; step++ {
		want, err := totpCodeForStep(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > lastStep && !found {
			matched, found = step, true
		}
	}
	return matched, found
}

// normalizeSecondFactorInput strips what people type around a code: spaces
// and dashes, and upper case in recovery codes.
func normalizeSecondFactorInput(input string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(input) {
		if r == ' ' || r == '-' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func hashRecoveryCode(code string) string {
	return hashPersonalAccessToken("recovery:" + normalizeSecondFactorInput(code))
}

// newRecoveryCodes returns fresh codes for display and their hashes for the
// store. A code is 10 base32 characters (50 random bits), shown as xxxxx-xxxxx.
func newRecoveryCodes() (codes, hashes []string) {
	for i := 0; i < recoveryCodeCount; i++ {
		raw, err := base64.RawURLEncoding.DecodeString(randomToken(8))
		if err != nil {
			panic(err)
		}
		plain := strings.ToLower(totpEncoding.EncodeToString(raw))[:recoveryCodeChars]
		codes = append(codes, plain[:5]+"-"+plain[5:])
		hashes = append(hashes, hashRecoveryCode(plain))
	}
	return codes, hashes
}

// secondFactorRequiredLocked reports whether the configuration demands a
// second factor for user.
func (m *Manager) secondFactorRequiredLocked(user *userRecord) bool {
	switch m.cfg.RequireSecondFactor {
	case SecondFactorAll:
		return true
	case SecondFactorAdmins:
		return user.IsAdmin
	}
	return false
}

// secondFactorBlockedLocked reports how long the account is still closed to
// second-factor codes after too many wrong ones, or zero.
func secondFactorBlockedLocked(user *userRecord, now time.Time) time.Duration {
	if remaining := time.Unix(user.SecondFactorBlockedUntil, 0).Sub(now); user.SecondFactorBlockedUntil > 0 && remaining > 0 {
		return remaining
	}
	return 0
}

// recordSecondFactorFailureLocked counts a wrong code on the account. The
// caller saves.
func recordSecondFactorFailureLocked(user *userRecord, now time.Time) {
	if user.SecondFactorWindowStart == 0 || now.Sub(time.Unix(user.SecondFactorWindowStart, 0)) > secondFactorFailureWindow {
		user.SecondFactorWindowStart = now.Unix()
		user.SecondFactorFailures = 0
	}
	user.SecondFactorFailures++
	if user.SecondFactorFailures >= secondFactorFailureLimit {
		user.SecondFactorBlockedUntil = now.Add(secondFactorFailureBlock).Unix()
		user.SecondFactorFailures = 0
		user.SecondFactorWindowStart = now.Unix()
	}
}

func clearSecondFactorFailuresLocked(user *userRecord) {
	user.SecondFactorFailures = 0
	user.SecondFactorWindowStart = 0
	user.SecondFactorBlockedUntil = 0
}

func tooManyAttemptsMessage(blocked time.Duration) string {
	return fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1)
}

// verifySecondFactorLocked checks a code from the app or a recovery code
// against user and uses it up: a TOTP step is remembered, a recovery code is
// removed. The caller saves.
func (m *Manager) verifySecondFactorLocked(user *userRecord, input string, now time.Time) (string, bool) {
	if user.TOTPSecret == "" {
		return "", false
	}
	// While the account is closed after too many wrong codes, a right one
	// is refused as well. Callers check secondFactorBlockedLocked first to
	// say so; this is the backstop.
	if secondFactorBlockedLocked(user, now) > 0 {
		return "", false
	}
	kind, ok := m.matchSecondFactorLocked(user, input, now)
	if ok {
		clearSecondFactorFailuresLocked(user)
	} else {
		recordSecondFactorFailureLocked(user, now)
	}
	return kind, ok
}

func (m *Manager) matchSecondFactorLocked(user *userRecord, input string, now time.Time) (string, bool) {
	value := normalizeSecondFactorInput(input)
	if len(value) == totpDigits && isDigits(value) {
		step, ok := matchTOTP(user.TOTPSecret, value, now, user.TOTPLastStep)
		if !ok {
			return "", false
		}
		user.TOTPLastStep = step
		return "totp", true
	}
	if len(value) != recoveryCodeChars {
		return "", false
	}
	hash := hashRecoveryCode(value)
	matched := -1
	for i, stored := range user.RecoveryCodeHashes {
		if subtle.ConstantTimeCompare([]byte(stored), []byte(hash)) == 1 {
			matched = i
		}
	}
	if matched < 0 {
		return "", false
	}
	user.RecoveryCodeHashes = append(user.RecoveryCodeHashes[:matched:matched], user.RecoveryCodeHashes[matched+1:]...)
	return "recovery", true
}

// enableSecondFactorLocked stores secret as the user's factor, issues fresh
// recovery codes and returns them for display.
func (m *Manager) enableSecondFactorLocked(user *userRecord, secret string, step int64, now time.Time) []string {
	codes, hashes := newRecoveryCodes()
	user.TOTPSecret = secret
	user.TOTPEnabledAt = now.Unix()
	user.TOTPLastStep = step
	user.RecoveryCodeHashes = hashes
	user.UpdatedAt = now.Unix()
	return codes
}

func (m *Manager) clearSecondFactorLocked(user *userRecord, now time.Time) {
	user.TOTPSecret = ""
	user.TOTPEnabledAt = 0
	user.TOTPLastStep = 0
	user.RecoveryCodeHashes = nil
	clearSecondFactorFailuresLocked(user)
	user.UpdatedAt = now.Unix()
	m.deleteUserEnrollmentsLocked(user.ID)
}

func (m *Manager) deleteUserEnrollmentsLocked(userID string) {
	for key, enrollment := range m.enrollments {
		if enrollment.UserID == userID {
			delete(m.enrollments, key)
		}
	}
}

// enrollmentKey names the session a factor setup belongs to.
func enrollmentKey(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// ResetUserSecondFactor removes a user's second factor and recovery codes
// and ends the user's browser sessions. It is the admin's way to help a user
// who lost the device. Where a factor is required, the user sets up a new one
// at the next login.
func (m *Manager) ResetUserSecondFactor(userID string) error {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[strings.TrimSpace(userID)]
	if !ok {
		return fmt.Errorf("user not found")
	}
	if user.TOTPSecret == "" {
		return fmt.Errorf("Fuer dieses Konto ist kein zweiter Faktor eingerichtet.")
	}
	m.clearSecondFactorLocked(user, now)
	m.deleteUserSessionsLocked(user.ID, "")
	log.Printf("second factor reset by admin user=%q", user.Email)
	return m.saveAndNotifyLocked()
}

func (m *Manager) cleanupPendingLocked(now time.Time) {
	for token, pending := range m.pendingLogins {
		if !pending.ExpiresAt.After(now) {
			delete(m.pendingLogins, token)
		}
	}
	for key, enrollment := range m.enrollments {
		if !enrollment.ExpiresAt.After(now) {
			delete(m.enrollments, key)
		}
	}
}

// finishPasswordStep runs after a correct password (or a fresh signup). It
// either starts the session or, when a second factor is set up or required,
// parks the login and sends the browser to the second step. It reports
// whether the login is complete.
func (m *Manager) finishPasswordStep(w http.ResponseWriter, r *http.Request, userID, next string) (bool, error) {
	now := time.Now()
	m.mu.Lock()
	user, ok := m.data.Users[userID]
	if !ok {
		m.mu.Unlock()
		return false, ErrNotAuthenticated
	}
	hasFactor := user.TOTPSecret != ""
	mustEnroll := !hasFactor && m.secondFactorRequiredLocked(user)
	if !hasFactor && !mustEnroll {
		m.mu.Unlock()
		if err := m.startSession(w, r, userID); err != nil {
			return false, err
		}
		if next == "" {
			next = "/account"
		}
		http.Redirect(w, r, next, http.StatusFound)
		return true, nil
	}

	m.cleanupPendingLocked(now)
	pending := &pendingLogin{UserID: userID, Next: next, ExpiresAt: now.Add(pendingLoginTTL)}
	target := "/account/login/2fa"
	if mustEnroll {
		pending.EnrollSecret = newTOTPSecret()
		target = "/account/login/2fa/setup"
	}
	token := randomToken(32)
	if m.pendingLogins == nil {
		m.pendingLogins = make(map[string]*pendingLogin)
	}
	m.pendingLogins[token] = pending
	m.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     pendingLoginCookieName,
		Value:    token,
		Path:     pendingLoginCookiePath,
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(pendingLoginTTL.Seconds()),
	})
	http.Redirect(w, r, target, http.StatusFound)
	return false, nil
}

func (m *Manager) clearPendingLoginCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     pendingLoginCookieName,
		Value:    "",
		Path:     pendingLoginCookiePath,
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// pendingLoginFor returns a copy of the request's pending login together
// with its token and the user's email.
func (m *Manager) pendingLoginFor(r *http.Request) (string, pendingLogin, string, bool) {
	cookie, err := r.Cookie(pendingLoginCookieName)
	if err != nil || cookie.Value == "" {
		return "", pendingLogin{}, "", false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupPendingLocked(now)
	pending, ok := m.pendingLogins[cookie.Value]
	if !ok {
		return "", pendingLogin{}, "", false
	}
	user, ok := m.data.Users[pending.UserID]
	if !ok {
		delete(m.pendingLogins, cookie.Value)
		return "", pendingLogin{}, "", false
	}
	return cookie.Value, *pending, user.Email, true
}

func loginURLWithNext(next string) string {
	if next == "" {
		return "/account/login"
	}
	return "/account/login?next=" + url.QueryEscape(next)
}

// HandleAccountLoginSecondFactor is the second login step for an account
// with a second factor: it asks for a code from the app or a recovery code.
func (m *Manager) HandleAccountLoginSecondFactor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	token, pending, email, ok := m.pendingLoginFor(r)
	if !ok || pending.EnrollSecret != "" {
		http.Redirect(w, r, "/account/login", http.StatusFound)
		return
	}
	render := func(status int, message string) {
		renderHTMLStatus(w, status, secondFactorLoginTemplate, map[string]any{
			"CSRFToken": m.ensureCSRFCookie(w, r),
			"Email":     email,
			"Error":     message,
			"Title":     m.cfg.PortalTitle,
		})
	}
	if r.Method == http.MethodGet {
		render(http.StatusOK, "")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	throttleEmail := normalizeEmail(email)
	clientIP := m.clientIP(r)
	unlockLogin := m.loginLocks.lock(throttleEmail)
	defer unlockLogin()
	if blocked := m.loginBlockedFor(throttleEmail, clientIP); blocked > 0 {
		minutes := int(blocked/time.Minute) + 1
		w.Header().Set("Retry-After", strconv.Itoa(int(blocked.Seconds())+1))
		log.Printf("second factor throttled email=%q client=%s retry_after=%s", throttleEmail, clientIP, blocked.Round(time.Second))
		render(http.StatusTooManyRequests, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", minutes))
		return
	}

	now := time.Now()
	m.mu.Lock()
	current, stillPending := m.pendingLogins[token]
	user, userOK := m.data.Users[pending.UserID]
	if !stillPending || !userOK || user.TOTPSecret == "" {
		delete(m.pendingLogins, token)
		m.mu.Unlock()
		m.clearPendingLoginCookie(w, r)
		http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
		return
	}
	if blocked := secondFactorBlockedLocked(user, now); blocked > 0 {
		m.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(blocked.Seconds())+1))
		log.Printf("second factor closed for account email=%q client=%s retry_after=%s", throttleEmail, clientIP, blocked.Round(time.Second))
		render(http.StatusTooManyRequests, tooManyAttemptsMessage(blocked))
		return
	}
	kind, valid := m.verifySecondFactorLocked(user, r.FormValue("code"), now)
	if !valid {
		current.Failures++
		exhausted := current.Failures >= pendingLoginMaxFailures
		if exhausted {
			delete(m.pendingLogins, token)
		}
		// The failure count on the account must reach the store.
		_ = m.saveLocked()
		m.mu.Unlock()
		m.recordLoginFailure(throttleEmail, clientIP)
		log.Printf("second factor failed email=%q client=%s", throttleEmail, clientIP)
		if exhausted {
			m.clearPendingLoginCookie(w, r)
			http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
			return
		}
		render(http.StatusOK, "Der Code stimmt nicht. Bitte den aktuellen Code aus der App eingeben.")
		return
	}
	delete(m.pendingLogins, token)
	recoveryLeft := len(user.RecoveryCodeHashes)
	isAdmin := user.IsAdmin
	// The used-up code is saved together with the session below.
	m.mu.Unlock()

	m.recordLoginSuccess(throttleEmail, clientIP)
	log.Printf("login succeeded email=%q client=%s admin=%t second_factor=%s recovery_codes_left=%d", email, clientIP, isAdmin, kind, recoveryLeft)
	if err := m.startSessionWithSecondFactor(w, r, pending.UserID, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.clearPendingLoginCookie(w, r)
	next := pending.Next
	if next == "" {
		next = "/account"
	}
	if kind == "recovery" {
		// Someone who is down to recovery codes should see how many are
		// left, so the login stops at the factor page first.
		next = "/account/2fa?notice=recovery&next=" + url.QueryEscape(next)
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// HandleAccountLoginSecondFactorSetup is the second login step for an
// account that must have a second factor and has none: the factor is set up
// before the session starts.
func (m *Manager) HandleAccountLoginSecondFactorSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	token, pending, email, ok := m.pendingLoginFor(r)
	if !ok || pending.EnrollSecret == "" {
		http.Redirect(w, r, "/account/login", http.StatusFound)
		return
	}
	render := func(message string) {
		data := m.enrollmentViewData(email, pending.EnrollSecret)
		data["CSRFToken"] = m.ensureCSRFCookie(w, r)
		data["Error"] = message
		data["Title"] = m.cfg.PortalTitle
		data["Action"] = "/account/login/2fa/setup"
		data["Forced"] = true
		renderHTML(w, secondFactorSetupTemplate, data)
	}
	if r.Method == http.MethodGet {
		render("")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	now := time.Now()
	code := normalizeSecondFactorInput(r.FormValue("code"))
	m.mu.Lock()
	current, stillPending := m.pendingLogins[token]
	user, userOK := m.data.Users[pending.UserID]
	if !stillPending || !userOK || user.TOTPSecret != "" {
		delete(m.pendingLogins, token)
		m.mu.Unlock()
		m.clearPendingLoginCookie(w, r)
		http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
		return
	}
	step, valid := matchTOTP(current.EnrollSecret, code, now, 0)
	if !valid {
		current.Failures++
		exhausted := current.Failures >= pendingLoginMaxFailures
		if exhausted {
			delete(m.pendingLogins, token)
		}
		m.mu.Unlock()
		if exhausted {
			m.clearPendingLoginCookie(w, r)
			http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
			return
		}
		render("Der Code stimmt nicht. Bitte den aktuellen Code aus der App eingeben.")
		return
	}
	codes := m.enableSecondFactorLocked(user, current.EnrollSecret, step, now)
	delete(m.pendingLogins, token)
	// Sessions from before the factor existed must not outlive it.
	m.deleteUserSessionsLocked(user.ID, "")
	if err := m.saveAndNotifyLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	clientIP := m.clientIP(r)
	m.recordLoginSuccess(normalizeEmail(email), clientIP)
	log.Printf("second factor set up at login email=%q client=%s", email, clientIP)
	if err := m.startSessionWithSecondFactor(w, r, pending.UserID, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.clearPendingLoginCookie(w, r)
	next := pending.Next
	if next == "" {
		next = "/account"
	}
	renderHTML(w, recoveryCodesTemplate, map[string]any{
		"Codes": codes,
		"Next":  next,
		"Title": m.cfg.PortalTitle,
	})
}

// enrollmentViewData builds what the setup page shows for a secret: the QR
// code as an inline image and the secret for typing.
func (m *Manager) enrollmentViewData(email, secret string) map[string]any {
	issuer := strings.TrimSpace(m.cfg.PortalTitle)
	if issuer == "" {
		issuer = "MCP Gateway"
	}
	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", issuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", strconv.Itoa(totpDigits))
	query.Set("period", strconv.Itoa(totpPeriodSeconds))
	uri := "otpauth://totp/" + url.PathEscape(issuer+":"+email) + "?" + strings.ReplaceAll(query.Encode(), "+", "%20")

	data := map[string]any{
		"Email":        email,
		"Secret":       groupSecret(secret),
		"OTPAuthURI":   uri,
		"QRCodeFailed": true,
	}
	if code, err := qr.Encode(uri, qr.M); err == nil {
		code.Scale = 5
		data["QRCode"] = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
		data["QRCodeFailed"] = false
	}
	return data
}

func groupSecret(secret string) string {
	var parts []string
	for len(secret) > 4 {
		parts = append(parts, secret[:4])
		secret = secret[4:]
	}
	if secret != "" {
		parts = append(parts, secret)
	}
	return strings.Join(parts, " ")
}

// sessionSecondFactorFresh reports whether the request's session passed a
// second-factor check recently enough for a sensitive action.
func (m *Manager) sessionSecondFactorFreshLocked(r *http.Request, now time.Time) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	session, ok := m.data.Sessions[cookie.Value]
	if !ok || session.SecondFactorAt == 0 {
		return false
	}
	return now.Sub(time.Unix(session.SecondFactorAt, 0)) <= secondFactorFreshFor
}

// secondFactorCodeNeeded reports whether a sensitive action by this session
// has to come with a code: the user has a second factor and the last check
// is older than secondFactorFreshFor.
func (m *Manager) secondFactorCodeNeeded(r *http.Request, userID string) bool {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[userID]
	if !ok || user.TOTPSecret == "" {
		return false
	}
	return !m.sessionSecondFactorFreshLocked(r, now)
}

// confirmSecondFactor is the gate in front of sensitive account actions
// (password, tokens, factors). Without a second factor on the account it
// lets everything through. With one, the session must have been checked
// within secondFactorFreshFor, or the form must carry a valid code in
// second_factor_code, which then counts as a fresh check.
func (m *Manager) confirmSecondFactor(r *http.Request, identity *Identity) error {
	if !m.secondFactorCodeNeeded(r, identity.UserID) {
		return nil
	}
	throttleEmail := normalizeEmail(identity.Email)
	clientIP := m.clientIP(r)
	unlockLogin := m.loginLocks.lock(throttleEmail)
	defer unlockLogin()
	if blocked := m.loginBlockedFor(throttleEmail, clientIP); blocked > 0 {
		return fmt.Errorf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1)
	}
	input := r.FormValue("second_factor_code")
	if strings.TrimSpace(input) == "" {
		return fmt.Errorf("Bitte den aktuellen Code aus der Authenticator-App eingeben. Die letzte Bestaetigung liegt zu lange zurueck.")
	}

	now := time.Now()
	m.mu.Lock()
	user, ok := m.data.Users[identity.UserID]
	if !ok {
		m.mu.Unlock()
		return ErrNotAuthenticated
	}
	if blocked := secondFactorBlockedLocked(user, now); blocked > 0 {
		m.mu.Unlock()
		return fmt.Errorf("%s", tooManyAttemptsMessage(blocked))
	}
	if _, valid := m.verifySecondFactorLocked(user, input, now); !valid {
		_ = m.saveLocked()
		m.mu.Unlock()
		m.recordLoginFailure(throttleEmail, clientIP)
		log.Printf("second factor confirmation failed email=%q client=%s", throttleEmail, clientIP)
		return fmt.Errorf("Der Code stimmt nicht. Bitte den aktuellen Code aus der App eingeben.")
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if session, ok := m.data.Sessions[cookie.Value]; ok {
			session.SecondFactorAt = now.Unix()
		}
	}
	err := m.saveLocked()
	m.mu.Unlock()
	return err
}

// SecondFactorStatus is what the account pages show about a user's factor.
type SecondFactorStatus struct {
	Enabled           bool
	EnabledAt         time.Time
	RecoveryCodesLeft int
	Required          bool
}

func (m *Manager) secondFactorStatus(userID string) SecondFactorStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[userID]
	if !ok {
		return SecondFactorStatus{}
	}
	status := SecondFactorStatus{
		Enabled:           user.TOTPSecret != "",
		RecoveryCodesLeft: len(user.RecoveryCodeHashes),
		Required:          m.secondFactorRequiredLocked(user),
	}
	if user.TOTPEnabledAt > 0 {
		status.EnabledAt = time.Unix(user.TOTPEnabledAt, 0)
	}
	return status
}

// accountSecondFactorRequest does what every POST of the factor pages needs
// first: session, method, form and CSRF token.
func (m *Manager) accountSecondFactorRequest(w http.ResponseWriter, r *http.Request) (*Identity, bool) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account/2fa"), http.StatusFound)
		return nil, false
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return nil, false
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return nil, false
	}
	return identity, true
}

// HandleAccountSecondFactor shows the state of the user's second factor.
// Without one it shows the setup: a new secret as QR code and a form that
// confirms it with a code and the password.
func (m *Manager) HandleAccountSecondFactor(w http.ResponseWriter, r *http.Request) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account/2fa"), http.StatusFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	// The notice is picked from a fixed list, so a link cannot put words
	// of its own on this page.
	notice := ""
	switch r.URL.Query().Get("notice") {
	case "recovery":
		notice = "Du hast dich mit einem Wiederherstellungscode angemeldet. Er ist damit verbraucht."
	case "removed":
		notice = "Zweiter Faktor entfernt."
	}
	m.renderAccountSecondFactor(w, r, identity, notice, "", http.StatusOK)
}

func (m *Manager) renderAccountSecondFactor(w http.ResponseWriter, r *http.Request, identity *Identity, notice, errText string, status int) {
	state := m.secondFactorStatus(identity.UserID)
	if state.Enabled {
		renderHTMLStatus(w, status, secondFactorManageTemplate, map[string]any{
			"CSRFToken": m.ensureCSRFCookie(w, r),
			"Email":     identity.Email,
			"Status":    state,
			"NeedCode":  m.secondFactorCodeNeeded(r, identity.UserID),
			"Notice":    notice,
			"Error":     errText,
			"Next":      sanitizeNext(r.URL.Query().Get("next")),
			"Title":     m.cfg.PortalTitle,
		})
		return
	}

	now := time.Now()
	m.mu.Lock()
	m.cleanupPendingLocked(now)
	key := enrollmentKey(r)
	enrollment, ok := m.enrollments[key]
	if !ok || enrollment.UserID != identity.UserID {
		enrollment = &pendingEnrollment{UserID: identity.UserID, Secret: newTOTPSecret(), ExpiresAt: now.Add(enrollmentTTL)}
		if m.enrollments == nil {
			m.enrollments = make(map[string]*pendingEnrollment)
		}
		m.enrollments[key] = enrollment
	}
	secret := enrollment.Secret
	m.mu.Unlock()

	data := m.enrollmentViewData(identity.Email, secret)
	data["CSRFToken"] = m.ensureCSRFCookie(w, r)
	data["Notice"] = notice
	data["Error"] = errText
	data["Title"] = m.cfg.PortalTitle
	data["Action"] = "/account/2fa/confirm"
	data["Forced"] = false
	renderHTMLStatus(w, status, secondFactorSetupTemplate, data)
}

// HandleAccountSecondFactorConfirm turns the secret shown on the setup page
// into the user's second factor. It needs a code from the app, which proves
// the app has the secret, and the password, so a stolen session alone cannot
// attach a stranger's app to the account.
func (m *Manager) HandleAccountSecondFactorConfirm(w http.ResponseWriter, r *http.Request) {
	identity, ok := m.accountSecondFactorRequest(w, r)
	if !ok {
		return
	}
	throttleEmail := normalizeEmail(identity.Email)
	clientIP := m.clientIP(r)
	unlockLogin := m.loginLocks.lock(throttleEmail)
	defer unlockLogin()
	if blocked := m.loginBlockedFor(throttleEmail, clientIP); blocked > 0 {
		m.renderAccountSecondFactor(w, r, identity, "", fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1), http.StatusTooManyRequests)
		return
	}
	if _, err := m.authenticateUser(identity.Email, r.FormValue("current_password")); err != nil {
		m.recordLoginFailure(throttleEmail, clientIP)
		m.renderAccountSecondFactor(w, r, identity, "", "Das Passwort stimmt nicht.", http.StatusOK)
		return
	}

	now := time.Now()
	code := normalizeSecondFactorInput(r.FormValue("code"))
	m.mu.Lock()
	m.cleanupPendingLocked(now)
	user, userOK := m.data.Users[identity.UserID]
	enrollment, enrolling := m.enrollments[enrollmentKey(r)]
	if !userOK || user.TOTPSecret != "" || !enrolling || enrollment.UserID != identity.UserID {
		m.mu.Unlock()
		http.Redirect(w, r, "/account/2fa", http.StatusFound)
		return
	}
	step, valid := matchTOTP(enrollment.Secret, code, now, 0)
	if !valid {
		m.mu.Unlock()
		m.renderAccountSecondFactor(w, r, identity, "", "Der Code stimmt nicht. Bitte den aktuellen Code aus der App eingeben.", http.StatusOK)
		return
	}
	codes := m.enableSecondFactorLocked(user, enrollment.Secret, step, now)
	m.deleteUserEnrollmentsLocked(identity.UserID)
	keepSession := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		keepSession = cookie.Value
		if session, ok := m.data.Sessions[keepSession]; ok {
			session.SecondFactorAt = now.Unix()
		}
	}
	// Other sessions were opened without the factor and end here.
	m.deleteUserSessionsLocked(user.ID, keepSession)
	if err := m.saveAndNotifyLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	log.Printf("second factor set up email=%q client=%s", identity.Email, clientIP)
	renderHTML(w, recoveryCodesTemplate, map[string]any{
		"Codes": codes,
		"Next":  "/account/2fa",
		"Title": m.cfg.PortalTitle,
	})
}

// HandleAccountSecondFactorRecovery replaces the recovery codes with ten new
// ones. The old ones stop working.
func (m *Manager) HandleAccountSecondFactorRecovery(w http.ResponseWriter, r *http.Request) {
	identity, ok := m.accountSecondFactorRequest(w, r)
	if !ok {
		return
	}
	if err := m.confirmSecondFactor(r, identity); err != nil {
		m.renderAccountSecondFactor(w, r, identity, "", err.Error(), http.StatusOK)
		return
	}
	m.mu.Lock()
	user, userOK := m.data.Users[identity.UserID]
	if !userOK || user.TOTPSecret == "" {
		m.mu.Unlock()
		http.Redirect(w, r, "/account/2fa", http.StatusFound)
		return
	}
	codes, hashes := newRecoveryCodes()
	user.RecoveryCodeHashes = hashes
	user.UpdatedAt = time.Now().Unix()
	if err := m.saveLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	log.Printf("recovery codes renewed email=%q", identity.Email)
	renderHTML(w, recoveryCodesTemplate, map[string]any{
		"Codes": codes,
		"Next":  "/account/2fa",
		"Title": m.cfg.PortalTitle,
	})
}

// HandleAccountSecondFactorDisable removes the user's second factor. Where a
// factor is required this ends the session: the next login sets up a new
// one. That is also the way to move to a new phone.
func (m *Manager) HandleAccountSecondFactorDisable(w http.ResponseWriter, r *http.Request) {
	identity, ok := m.accountSecondFactorRequest(w, r)
	if !ok {
		return
	}
	// The form's required box is only checked by the browser.
	if r.FormValue("confirm_disable") != "1" {
		m.renderAccountSecondFactor(w, r, identity, "", "Nicht entfernt: Bitte bestaetigen, dass der zweite Faktor entfernt werden soll.", http.StatusBadRequest)
		return
	}
	if err := m.confirmSecondFactor(r, identity); err != nil {
		m.renderAccountSecondFactor(w, r, identity, "", err.Error(), http.StatusOK)
		return
	}
	now := time.Now()
	m.mu.Lock()
	user, userOK := m.data.Users[identity.UserID]
	if !userOK || user.TOTPSecret == "" {
		m.mu.Unlock()
		http.Redirect(w, r, "/account/2fa", http.StatusFound)
		return
	}
	required := m.secondFactorRequiredLocked(user)
	m.clearSecondFactorLocked(user, now)
	if required {
		m.deleteUserSessionsLocked(user.ID, "")
	}
	if err := m.saveAndNotifyLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	log.Printf("second factor removed email=%q required=%t", identity.Email, required)
	if required {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account/2fa"), http.StatusFound)
		return
	}
	http.Redirect(w, r, "/account/2fa?notice=removed", http.StatusFound)
}

const secondFactorLoginTemplate = `
{{define "body"}}
<div>
  <h1>Zweiter Schritt</h1>
  <p class="muted" style="margin-top:.3rem;">Anmeldung als <strong>{{.Email}}</strong>. Gib den 6-stelligen Code aus deiner Authenticator-App ein.</p>
</div>
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
<form method="post" action="/account/login/2fa" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <div class="field" style="margin-top:0;">
    <label for="code">Code</label>
    <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required autofocus>
    <p class="hint">Kein Zugriff auf die App? Dann hier einen Wiederherstellungscode eingeben. Jeder gilt einmal.</p>
  </div>
  <button type="submit" class="btn btn-primary" style="justify-content:center; margin-top:.4rem;">Best&auml;tigen</button>
</form>
<p class="hint"><a href="/account/login">Zur&uuml;ck zur Anmeldung</a></p>
{{end}}
`

const secondFactorSetupTemplate = `
{{define "body"}}
<div>
  <h1>Zweiten Faktor einrichten</h1>
  <p class="muted" style="margin-top:.3rem;">{{if .Forced}}F&uuml;r dieses Konto ist ein zweiter Faktor Pflicht. Richte ihn jetzt ein, danach geht die Anmeldung weiter.{{else}}Konto <strong>{{.Email}}</strong>. Nach der Einrichtung fragt die Anmeldung zus&auml;tzlich zum Passwort nach einem Code aus deiner App.{{end}}</p>
</div>
{{if .Notice}}<div class="callout success">{{.Notice}}</div>{{end}}
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
<div>
  <div class="fieldset-title" style="margin-top:0;">1. In der Authenticator-App scannen</div>
  {{if .QRCode}}<p><img src="{{.QRCode}}" alt="QR-Code f&uuml;r die Authenticator-App" style="background:#fff; padding:.5rem; border-radius:.4rem; max-width:100%;"></p>{{end}}
  <p class="hint">{{if .QRCodeFailed}}Der QR-Code lie&szlig; sich nicht erzeugen. {{end}}Ohne Kamera diesen Schl&uuml;ssel von Hand eintragen (zeitbasiert, 6 Stellen, 30 Sekunden):</p>
  <p class="mono" style="word-break:break-all;">{{.Secret}}</p>
</div>
<form method="post" action="{{.Action}}" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <div class="fieldset-title" style="margin-top:0;">2. Mit einem Code best&auml;tigen</div>
  <div class="field" style="margin-top:0;">
    <label for="code">Code aus der App</label>
    <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required>
  </div>
  {{if not .Forced}}
  <div class="field">
    <label for="current_password">Aktuelles Passwort</label>
    <input id="current_password" name="current_password" type="password" required autocomplete="current-password">
  </div>
  {{end}}
  <button type="submit" class="btn btn-primary" style="justify-content:center; margin-top:.4rem;">Zweiten Faktor aktivieren</button>
</form>
{{if not .Forced}}<p class="hint"><a href="/account">Zur&uuml;ck zum Account</a></p>{{end}}
{{end}}
`

const recoveryCodesTemplate = `
{{define "body"}}
<div>
  <h1>Wiederherstellungscodes</h1>
  <p class="muted" style="margin-top:.3rem;">Der zweite Faktor ist aktiv. Diese Codes siehst du nur jetzt. Bewahre sie getrennt vom Handy auf, zum Beispiel im Passwortmanager.</p>
</div>
<div class="callout success" style="display:block;">
  {{range .Codes}}<div class="mono">{{.}}</div>{{end}}
</div>
<p class="hint">Jeder Code ersetzt einmal den Code aus der App, wenn du keinen Zugriff auf sie hast. Fr&uuml;her ausgegebene Codes gelten nicht mehr.</p>
<div class="cluster">
  <a class="btn btn-primary btn-sm" href="{{.Next}}">Ich habe die Codes gesichert, weiter</a>
</div>
{{end}}
`

const secondFactorManageTemplate = `
{{define "body"}}
<div>
  <h1>Zweiter Faktor</h1>
  <p class="muted" style="margin-top:.3rem;">Konto <strong>{{.Email}}</strong></p>
</div>
{{if .Notice}}<div class="callout success">{{.Notice}}</div>{{end}}
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
<div class="stat-row">
  <div class="stat-tile"><div class="label">Authenticator-App</div><div class="value" style="font-size:1.05rem;">aktiv{{if not .Status.EnabledAt.IsZero}} seit {{.Status.EnabledAt.Format "2006-01-02"}}{{end}}</div></div>
  <div class="stat-tile"><div class="label">Wiederherstellungscodes</div><div class="value">{{.Status.RecoveryCodesLeft}}</div></div>
  <div class="stat-tile"><div class="label">Pflicht</div><div class="value" style="font-size:1.05rem;">{{if .Status.Required}}ja{{else}}nein{{end}}</div></div>
</div>
{{if .Next}}<div class="cluster"><a class="btn btn-primary btn-sm" href="{{.Next}}">Weiter</a></div>{{end}}

<details>
  <summary>Neue Wiederherstellungscodes erzeugen</summary>
  <form method="post" action="/account/2fa/recovery" class="stack-sm" style="margin-top:.8rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <p class="hint">Erzeugt zehn neue Codes. Die bisherigen gelten danach nicht mehr.</p>
    {{if .NeedCode}}
    <div class="field" style="margin-top:0;">
      <label for="recovery_second_factor_code">Code aus der App</label>
      <input id="recovery_second_factor_code" name="second_factor_code" type="text" inputmode="numeric" autocomplete="one-time-code" required>
    </div>
    {{end}}
    <button type="submit" class="btn btn-sm" style="width:fit-content;">Neue Codes erzeugen</button>
  </form>
</details>

<details>
  <summary>Zweiten Faktor entfernen oder auf ein neues Ger&auml;t umziehen</summary>
  <form method="post" action="/account/2fa/disable" class="stack-sm" style="margin-top:.8rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <p class="hint">{{if .Status.Required}}F&uuml;r dieses Konto ist ein zweiter Faktor Pflicht. Nach dem Entfernen wirst du abgemeldet und richtest bei der n&auml;chsten Anmeldung einen neuen ein.{{else}}Danach reicht wieder das Passwort. Du kannst jederzeit einen neuen Faktor einrichten.{{end}}</p>
    {{if .NeedCode}}
    <div class="field" style="margin-top:0;">
      <label for="disable_second_factor_code">Code aus der App oder Wiederherstellungscode</label>
      <input id="disable_second_factor_code" name="second_factor_code" type="text" autocomplete="one-time-code" required>
    </div>
    {{end}}
    <label class="checkbox-row"><input type="checkbox" name="confirm_disable" value="1" required><span>Ich will den zweiten Faktor und alle Wiederherstellungscodes dieses Kontos entfernen.</span></label>
    <button type="submit" class="btn btn-sm btn-danger" style="width:fit-content;">Zweiten Faktor entfernen</button>
  </form>
</details>

<p class="hint"><a href="/account">Zur&uuml;ck zum Account</a></p>
{{end}}
`
