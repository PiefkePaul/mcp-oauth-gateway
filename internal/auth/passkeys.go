package auth

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkeys (WebAuthn) are a second factor next to the authenticator app:
// after the password the browser asks a passkey to sign a challenge, and
// the passkey checks the user itself (PIN, fingerprint, face). They do not
// replace the password.
//
// A ceremony has two requests. "begin" hands the browser a challenge and
// keeps the matching state in memory, bound to the login or session that
// asked. "finish" is a normal form post that carries the browser's answer.
// Each ceremony state is used once.

const (
	passkeyCeremonyTTL = 5 * time.Minute
	passkeyMaxPerUser  = 10
	passkeyNameMaxLen  = 60

	passkeyKindRegister = "register"
	passkeyKindLogin    = "login"
)

//go:embed passkey.js
var passkeyScript []byte

// passkeyRecord is one passkey of a user as it is stored.
type passkeyRecord struct {
	// ID names the passkey in forms. It is not the credential ID.
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Credential webauthn.Credential `json:"credential"`
	CreatedAt  int64               `json:"created_at"`
	LastUsedAt int64               `json:"last_used_at,omitempty"`
}

// Passkey is what the account pages show about a passkey.
type Passkey struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	LastUsedAt time.Time
}

func passkeySummaries(user *userRecord) []Passkey {
	out := make([]Passkey, 0, len(user.Passkeys))
	for _, record := range user.Passkeys {
		item := Passkey{ID: record.ID, Name: record.Name, CreatedAt: time.Unix(record.CreatedAt, 0)}
		if record.LastUsedAt > 0 {
			item.LastUsedAt = time.Unix(record.LastUsedAt, 0)
		}
		out = append(out, item)
	}
	return out
}

// passkeyCeremony is the server's half of a running ceremony.
type passkeyCeremony struct {
	UserID    string
	Kind      string
	Name      string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

// passkeyUser presents a user record to the WebAuthn library.
type passkeyUser struct {
	handle      []byte
	email       string
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u passkeyUser) WebAuthnName() string                       { return u.email }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.email }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// passkeyUserLocked builds the library's view of user. It gives the account
// its WebAuthn handle on first use; the caller saves the store when the
// ceremony ends well.
func passkeyUserLocked(user *userRecord) (passkeyUser, error) {
	handle, err := base64.RawURLEncoding.DecodeString(user.WebAuthnHandle)
	if err != nil || len(handle) == 0 {
		handle = make([]byte, 32)
		if _, err := rand.Read(handle); err != nil {
			return passkeyUser{}, err
		}
		user.WebAuthnHandle = base64.RawURLEncoding.EncodeToString(handle)
	}
	credentials := make([]webauthn.Credential, 0, len(user.Passkeys))
	for _, record := range user.Passkeys {
		credentials = append(credentials, record.Credential)
	}
	return passkeyUser{handle: handle, email: user.Email, credentials: credentials}, nil
}

// passkeysAvailable reports whether passkeys can be offered. A passkey is
// tied to the gateway's host name, so that name must come from the
// configuration and never from a request header.
func (m *Manager) passkeysAvailable() bool {
	_, err := m.webAuthn()
	return err == nil
}

func (m *Manager) webAuthn() (*webauthn.WebAuthn, error) {
	base := strings.TrimSpace(m.cfg.PublicBaseURL)
	if base == "" {
		return nil, errors.New("passkeys need MCP_GATEWAY_PUBLIC_BASE_URL")
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("passkeys need a valid MCP_GATEWAY_PUBLIC_BASE_URL")
	}
	name := strings.TrimSpace(m.cfg.PortalTitle)
	if name == "" {
		name = "MCP Gateway"
	}
	return webauthn.New(&webauthn.Config{
		RPID:          parsed.Hostname(),
		RPDisplayName: name,
		RPOrigins:     []string{parsed.Scheme + "://" + parsed.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
	})
}

func (m *Manager) sessionCeremonyKey(kind string, r *http.Request) string {
	token := m.sessionToken(r)
	if token == "" {
		return ""
	}
	return kind + ":s:" + token
}

func pendingCeremonyKey(kind, pendingToken string) string {
	return kind + ":p:" + pendingToken
}

func (m *Manager) storeCeremonyLocked(key string, ceremony *passkeyCeremony) {
	if m.ceremonies == nil {
		m.ceremonies = make(map[string]*passkeyCeremony)
	}
	m.ceremonies[key] = ceremony
}

// takeCeremonyLocked returns the ceremony stored under key and removes it,
// so every challenge can be answered once.
func (m *Manager) takeCeremonyLocked(key, kind, userID string, now time.Time) (*passkeyCeremony, bool) {
	ceremony, ok := m.ceremonies[key]
	if !ok || key == "" {
		return nil, false
	}
	delete(m.ceremonies, key)
	if ceremony.Kind != kind || ceremony.UserID != userID || !ceremony.ExpiresAt.After(now) {
		return nil, false
	}
	return ceremony, true
}

func (m *Manager) deleteUserCeremoniesLocked(userID string) {
	for key, ceremony := range m.ceremonies {
		if ceremony.UserID == userID {
			delete(m.ceremonies, key)
		}
	}
}

func passkeyName(input string, existing int) string {
	name := strings.Join(strings.Fields(input), " ")
	if runes := []rune(name); len(runes) > passkeyNameMaxLen {
		name = string(runes[:passkeyNameMaxLen])
	}
	if name == "" {
		name = "Passkey " + strconv.Itoa(existing+1)
	}
	return name
}

// beginPasskeyRegistrationLocked starts a registration for user and keeps
// its state under key.
func (m *Manager) beginPasskeyRegistrationLocked(user *userRecord, key, name string, now time.Time) (*protocol.CredentialCreation, error) {
	if len(user.Passkeys) >= passkeyMaxPerUser {
		return nil, fmt.Errorf("Mehr als %d Passkeys je Konto sind nicht moeglich.", passkeyMaxPerUser)
	}
	web, err := m.webAuthn()
	if err != nil {
		return nil, errors.New("Passkeys sind auf diesem Gateway nicht eingerichtet.")
	}
	account, err := passkeyUserLocked(user)
	if err != nil {
		return nil, err
	}
	exclusions := make([]protocol.CredentialDescriptor, 0, len(account.credentials))
	for i := range account.credentials {
		exclusions = append(exclusions, account.credentials[i].Descriptor())
	}
	options, session, err := web.BeginRegistration(account, webauthn.WithExclusions(exclusions))
	if err != nil {
		return nil, err
	}
	m.cleanupPendingLocked(now)
	m.storeCeremonyLocked(key, &passkeyCeremony{
		UserID:    user.ID,
		Kind:      passkeyKindRegister,
		Name:      passkeyName(name, len(user.Passkeys)),
		Session:   *session,
		ExpiresAt: now.Add(passkeyCeremonyTTL),
	})
	return options, nil
}

// finishPasskeyRegistrationLocked checks the browser's answer to a
// registration and returns the new passkey. The caller adds it to the user.
func (m *Manager) finishPasskeyRegistrationLocked(user *userRecord, key, response string, now time.Time) (*passkeyRecord, error) {
	ceremony, ok := m.takeCeremonyLocked(key, passkeyKindRegister, user.ID, now)
	if !ok {
		return nil, errors.New("no running passkey registration")
	}
	if len(user.Passkeys) >= passkeyMaxPerUser {
		return nil, errors.New("passkey limit reached")
	}
	web, err := m.webAuthn()
	if err != nil {
		return nil, err
	}
	account, err := passkeyUserLocked(user)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes([]byte(response))
	if err != nil {
		return nil, err
	}
	credential, err := web.CreateCredential(account, ceremony.Session, parsed)
	if err != nil {
		return nil, err
	}
	if !credential.Flags.UserVerified {
		return nil, errors.New("passkey did not verify the user")
	}
	for _, other := range m.data.Users {
		for _, record := range other.Passkeys {
			if bytes.Equal(record.Credential.ID, credential.ID) {
				return nil, errors.New("passkey is already registered")
			}
		}
	}
	return &passkeyRecord{
		ID:         randomToken(9),
		Name:       ceremony.Name,
		Credential: *credential,
		CreatedAt:  now.Unix(),
	}, nil
}

// beginPasskeyAssertionLocked starts a login ceremony with the user's
// passkeys and keeps its state under key.
func (m *Manager) beginPasskeyAssertionLocked(user *userRecord, key string, now time.Time) (*protocol.CredentialAssertion, error) {
	if len(user.Passkeys) == 0 {
		return nil, errors.New("Fuer dieses Konto ist kein Passkey eingerichtet.")
	}
	web, err := m.webAuthn()
	if err != nil {
		return nil, errors.New("Passkeys sind auf diesem Gateway nicht eingerichtet.")
	}
	account, err := passkeyUserLocked(user)
	if err != nil {
		return nil, err
	}
	options, session, err := web.BeginLogin(account, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	m.cleanupPendingLocked(now)
	m.storeCeremonyLocked(key, &passkeyCeremony{
		UserID:    user.ID,
		Kind:      passkeyKindLogin,
		Session:   *session,
		ExpiresAt: now.Add(passkeyCeremonyTTL),
	})
	return options, nil
}

// finishPasskeyAssertionLocked checks the browser's answer to a login
// ceremony. On success it notes the use on the passkey; the caller saves.
func (m *Manager) finishPasskeyAssertionLocked(user *userRecord, key, response string, now time.Time) (*passkeyRecord, error) {
	ceremony, ok := m.takeCeremonyLocked(key, passkeyKindLogin, user.ID, now)
	if !ok {
		return nil, errors.New("no running passkey check")
	}
	web, err := m.webAuthn()
	if err != nil {
		return nil, err
	}
	account, err := passkeyUserLocked(user)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(response))
	if err != nil {
		return nil, err
	}
	credential, err := web.ValidateLogin(account, ceremony.Session, parsed)
	if err != nil {
		return nil, err
	}
	if !parsed.Response.AuthenticatorData.Flags.UserVerified() {
		return nil, errors.New("passkey did not verify the user")
	}
	if credential.Authenticator.CloneWarning {
		// The counter went backwards: a copy of the key may be in use.
		return nil, errors.New("passkey counter went backwards")
	}
	for _, record := range user.Passkeys {
		if bytes.Equal(record.Credential.ID, credential.ID) {
			record.Credential = *credential
			record.LastUsedAt = now.Unix()
			return record, nil
		}
	}
	return nil, errors.New("passkey does not belong to the account")
}

// passkeyBeginRequest does what every "begin" request needs first. These
// requests come from the page's script, so problems are answered as JSON.
func (m *Manager) passkeyBeginRequest(w http.ResponseWriter, r *http.Request) bool {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "unsupported method"})
		return false
	}
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid form"})
		return false
	}
	if !m.validateCSRFCookie(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Die Seite ist abgelaufen. Bitte neu laden."})
		return false
	}
	return true
}

func passkeyBeginError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// HandlePasskeyScript serves the script of the passkey pages. Pages that
// load it allow scripts from the gateway itself and nothing else.
func (m *Manager) HandlePasskeyScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(passkeyScript)
}

// HandlePasskeyLoginBegin starts the passkey check of the second login
// step.
func (m *Manager) HandlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !m.passkeyBeginRequest(w, r) {
		return
	}
	token, pending, email, ok := m.pendingLoginFor(r)
	if !ok || pending.EnrollSecret != "" {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Anmeldung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	if blocked := m.loginBlockedFor(normalizeEmail(email), m.clientIP(r)); blocked > 0 {
		passkeyBeginError(w, http.StatusTooManyRequests, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1))
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, userOK := m.data.Users[pending.UserID]
	if _, stillPending := m.pendingLogins[token]; !stillPending || !userOK {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Anmeldung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	if blocked := secondFactorBlockedLocked(user, now); blocked > 0 {
		passkeyBeginError(w, http.StatusTooManyRequests, tooManyAttemptsMessage(blocked))
		return
	}
	options, err := m.beginPasskeyAssertionLocked(user, pendingCeremonyKey(passkeyKindLogin, token), now)
	if err != nil {
		passkeyBeginError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, options)
}

// HandlePasskeyLoginFinish ends the second login step with a passkey.
func (m *Manager) HandlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	token, pending, email, ok := m.pendingLoginFor(r)
	if !ok || pending.EnrollSecret != "" {
		http.Redirect(w, r, "/account/login", http.StatusFound)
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
		w.Header().Set("Retry-After", strconv.Itoa(int(blocked.Seconds())+1))
		m.renderSecondStep(w, r, http.StatusTooManyRequests, email, pending.UserID, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1))
		return
	}

	now := time.Now()
	m.mu.Lock()
	current, stillPending := m.pendingLogins[token]
	user, userOK := m.data.Users[pending.UserID]
	if !stillPending || !userOK || !user.hasSecondFactor() {
		delete(m.pendingLogins, token)
		m.mu.Unlock()
		m.clearPendingLoginCookie(w, r)
		http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
		return
	}
	if blocked := secondFactorBlockedLocked(user, now); blocked > 0 {
		m.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(blocked.Seconds())+1))
		m.renderSecondStep(w, r, http.StatusTooManyRequests, email, pending.UserID, tooManyAttemptsMessage(blocked))
		return
	}
	record, err := m.finishPasskeyAssertionLocked(user, pendingCeremonyKey(passkeyKindLogin, token), r.FormValue("passkey_response"), now)
	if err != nil {
		current.Failures++
		exhausted := current.Failures >= pendingLoginMaxFailures
		if exhausted {
			delete(m.pendingLogins, token)
		}
		m.mu.Unlock()
		m.recordLoginFailure(throttleEmail, clientIP)
		log.Printf("passkey login failed email=%q client=%s err=%v", throttleEmail, clientIP, err)
		if exhausted {
			m.clearPendingLoginCookie(w, r)
			http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
			return
		}
		m.renderSecondStep(w, r, http.StatusOK, email, pending.UserID, "Der Passkey wurde nicht angenommen. Bitte erneut versuchen.")
		return
	}
	delete(m.pendingLogins, token)
	isAdmin := user.IsAdmin
	name := record.Name
	// The passkey's counter is saved together with the session below.
	m.mu.Unlock()

	m.recordLoginSuccess(throttleEmail, clientIP)
	log.Printf("login succeeded email=%q client=%s admin=%t second_factor=passkey passkey=%q", email, clientIP, isAdmin, name)
	if err := m.startSessionWithSecondFactor(w, r, pending.UserID, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.clearPendingLoginCookie(w, r)
	next := pending.Next
	if next == "" {
		next = "/account"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// HandlePasskeySetupBegin starts the registration of a passkey during a
// login that must set up a second factor first.
func (m *Manager) HandlePasskeySetupBegin(w http.ResponseWriter, r *http.Request) {
	if !m.passkeyBeginRequest(w, r) {
		return
	}
	token, pending, _, ok := m.pendingLoginFor(r)
	if !ok || pending.EnrollSecret == "" {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Anmeldung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, userOK := m.data.Users[pending.UserID]
	if _, stillPending := m.pendingLogins[token]; !stillPending || !userOK || user.hasSecondFactor() {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Anmeldung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	options, err := m.beginPasskeyRegistrationLocked(user, pendingCeremonyKey(passkeyKindRegister, token), r.FormValue("passkey_name"), now)
	if err != nil {
		passkeyBeginError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, options)
}

// HandlePasskeySetupFinish stores the passkey of a login that had to set up
// a second factor, and only then starts the session.
func (m *Manager) HandlePasskeySetupFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	token, pending, email, ok := m.pendingLoginFor(r)
	if !ok || pending.EnrollSecret == "" {
		http.Redirect(w, r, "/account/login", http.StatusFound)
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
	clientIP := m.clientIP(r)
	m.mu.Lock()
	current, stillPending := m.pendingLogins[token]
	user, userOK := m.data.Users[pending.UserID]
	if !stillPending || !userOK || user.hasSecondFactor() {
		delete(m.pendingLogins, token)
		m.mu.Unlock()
		m.clearPendingLoginCookie(w, r)
		http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
		return
	}
	record, err := m.finishPasskeyRegistrationLocked(user, pendingCeremonyKey(passkeyKindRegister, token), r.FormValue("passkey_response"), now)
	if err != nil {
		current.Failures++
		exhausted := current.Failures >= pendingLoginMaxFailures
		if exhausted {
			delete(m.pendingLogins, token)
		}
		m.mu.Unlock()
		log.Printf("passkey setup at login failed email=%q client=%s err=%v", email, clientIP, err)
		if exhausted {
			m.clearPendingLoginCookie(w, r)
			http.Redirect(w, r, loginURLWithNext(pending.Next), http.StatusFound)
			return
		}
		m.renderForcedSetup(w, r, email, pending.EnrollSecret, "Der Passkey wurde nicht angenommen. Bitte erneut versuchen.")
		return
	}
	codes := m.issueRecoveryCodesForFirstFactorLocked(user)
	user.Passkeys = append(user.Passkeys, record)
	user.UpdatedAt = now.Unix()
	delete(m.pendingLogins, token)
	// Sessions from before the factor existed must not outlive it.
	m.deleteUserSessionsLocked(user.ID, "")
	if err := m.saveAndNotifyLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	m.recordLoginSuccess(normalizeEmail(email), clientIP)
	log.Printf("passkey set up at login email=%q client=%s", email, clientIP)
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

// HandleAccountPasskeyRegisterBegin starts adding a passkey to the
// signed-in account. Like the authenticator app it needs the password, so
// a stolen session alone cannot attach a stranger's passkey, and on an
// account that already has a factor a recent check of that factor.
func (m *Manager) HandleAccountPasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !m.passkeyBeginRequest(w, r) {
		return
	}
	identity, err := m.identityFromSession(r)
	if err != nil {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Sitzung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	if err := m.confirmSecondFactor(r, identity); err != nil {
		passkeyBeginError(w, http.StatusForbidden, err.Error())
		return
	}
	if status, message := m.checkAccountPassword(r, identity); message != "" {
		passkeyBeginError(w, status, message)
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[identity.UserID]
	if !ok {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Sitzung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	options, err := m.beginPasskeyRegistrationLocked(user, m.sessionCeremonyKey(passkeyKindRegister, r), r.FormValue("passkey_name"), now)
	if err != nil {
		passkeyBeginError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, options)
}

// checkAccountPassword checks current_password of the form against the
// signed-in account, under the login throttle. An empty message means the
// password is right.
func (m *Manager) checkAccountPassword(r *http.Request, identity *Identity) (int, string) {
	throttleEmail := normalizeEmail(identity.Email)
	clientIP := m.clientIP(r)
	unlockLogin := m.loginLocks.lock(throttleEmail)
	defer unlockLogin()
	if blocked := m.loginBlockedFor(throttleEmail, clientIP); blocked > 0 {
		return http.StatusTooManyRequests, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1)
	}
	if _, err := m.authenticateUser(identity.Email, r.FormValue("current_password")); err != nil {
		m.recordLoginFailure(throttleEmail, clientIP)
		return http.StatusForbidden, "Das Passwort stimmt nicht."
	}
	return http.StatusOK, ""
}

// HandleAccountPasskeyRegisterFinish stores the passkey that the browser
// created for the running registration of this session.
func (m *Manager) HandleAccountPasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	identity, ok := m.accountSecondFactorRequest(w, r)
	if !ok {
		return
	}
	now := time.Now()
	m.mu.Lock()
	user, userOK := m.data.Users[identity.UserID]
	if !userOK {
		m.mu.Unlock()
		http.Redirect(w, r, "/account/2fa", http.StatusFound)
		return
	}
	record, err := m.finishPasskeyRegistrationLocked(user, m.sessionCeremonyKey(passkeyKindRegister, r), r.FormValue("passkey_response"), now)
	if err != nil {
		m.mu.Unlock()
		log.Printf("passkey registration failed email=%q client=%s err=%v", identity.Email, m.clientIP(r), err)
		m.renderAccountSecondFactor(w, r, identity, "", "Der Passkey wurde nicht angenommen. Bitte erneut versuchen.", http.StatusOK)
		return
	}
	first := !user.hasSecondFactor()
	codes := m.issueRecoveryCodesForFirstFactorLocked(user)
	user.Passkeys = append(user.Passkeys, record)
	user.UpdatedAt = now.Unix()
	if first {
		keepSession := ""
		if keepSession = m.sessionToken(r); keepSession != "" {
			if session, ok := m.data.Sessions[tokenKey(keepSession)]; ok {
				session.SecondFactorAt = now.Unix()
			}
		}
		// Other sessions were opened without the factor and end here.
		m.deleteUserSessionsLocked(user.ID, keepSession)
	}
	if err := m.saveAndNotifyLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	log.Printf("passkey added email=%q client=%s passkey=%q first_factor=%t", identity.Email, m.clientIP(r), record.Name, first)
	if first {
		renderHTML(w, recoveryCodesTemplate, map[string]any{
			"Codes": codes,
			"Next":  "/account/2fa",
			"Title": m.cfg.PortalTitle,
		})
		return
	}
	http.Redirect(w, r, "/account/2fa?notice=passkey-added", http.StatusFound)
}

// HandleAccountPasskeyConfirmBegin starts a passkey check that renews the
// session's second-factor confirmation for sensitive actions.
func (m *Manager) HandleAccountPasskeyConfirmBegin(w http.ResponseWriter, r *http.Request) {
	if !m.passkeyBeginRequest(w, r) {
		return
	}
	identity, err := m.identityFromSession(r)
	if err != nil {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Sitzung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	if blocked := m.loginBlockedFor(normalizeEmail(identity.Email), m.clientIP(r)); blocked > 0 {
		passkeyBeginError(w, http.StatusTooManyRequests, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1))
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[identity.UserID]
	if !ok {
		passkeyBeginError(w, http.StatusUnauthorized, "Die Sitzung ist abgelaufen. Bitte neu anmelden.")
		return
	}
	options, err := m.beginPasskeyAssertionLocked(user, m.sessionCeremonyKey(passkeyKindLogin, r), now)
	if err != nil {
		passkeyBeginError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, options)
}

// HandleAccountPasskeyConfirmFinish notes a passed passkey check on the
// session and sends the browser back to where it came from.
func (m *Manager) HandleAccountPasskeyConfirmFinish(w http.ResponseWriter, r *http.Request) {
	identity, ok := m.accountSecondFactorRequest(w, r)
	if !ok {
		return
	}
	if status, message := m.confirmWithPasskey(r, identity); message != "" {
		if status == http.StatusInternalServerError {
			http.Error(w, message, status)
			return
		}
		m.renderAccountSecondFactor(w, r, identity, "", message, status)
		return
	}
	next := sanitizeNext(r.FormValue("next"))
	if next == "" {
		next = "/account/2fa"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// confirmWithPasskey checks the passkey answer in the form field
// passkey_response against the ceremony the session started and notes a
// passed check on the session. It returns an empty message on success,
// otherwise the status and the message to show.
func (m *Manager) confirmWithPasskey(r *http.Request, identity *Identity) (int, string) {
	throttleEmail := normalizeEmail(identity.Email)
	clientIP := m.clientIP(r)
	unlockLogin := m.loginLocks.lock(throttleEmail)
	defer unlockLogin()
	if blocked := m.loginBlockedFor(throttleEmail, clientIP); blocked > 0 {
		return http.StatusTooManyRequests, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", int(blocked/time.Minute)+1)
	}
	now := time.Now()
	m.mu.Lock()
	user, userOK := m.data.Users[identity.UserID]
	if !userOK {
		m.mu.Unlock()
		return http.StatusOK, "Die Sitzung ist abgelaufen. Bitte neu anmelden."
	}
	if _, err := m.finishPasskeyAssertionLocked(user, m.sessionCeremonyKey(passkeyKindLogin, r), r.FormValue("passkey_response"), now); err != nil {
		m.mu.Unlock()
		m.recordLoginFailure(throttleEmail, clientIP)
		log.Printf("passkey confirmation failed email=%q client=%s err=%v", throttleEmail, clientIP, err)
		return http.StatusOK, "Der Passkey wurde nicht angenommen. Bitte erneut versuchen."
	}
	m.markSecondFactorLocked(r, now)
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return http.StatusInternalServerError, err.Error()
	}
	return 0, ""
}

// HandleAccountPasskeyDelete removes one passkey of the signed-in account.
func (m *Manager) HandleAccountPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	identity, ok := m.accountSecondFactorRequest(w, r)
	if !ok {
		return
	}
	if r.FormValue("confirm_passkey_delete") != "1" {
		m.renderAccountSecondFactor(w, r, identity, "", "Nicht entfernt: Bitte bestaetigen, dass der Passkey entfernt werden soll.", http.StatusBadRequest)
		return
	}
	if err := m.confirmSecondFactor(r, identity); err != nil {
		m.renderAccountSecondFactor(w, r, identity, "", err.Error(), http.StatusOK)
		return
	}
	now := time.Now()
	passkeyID := r.FormValue("passkey_id")
	m.mu.Lock()
	user, userOK := m.data.Users[identity.UserID]
	index := -1
	if userOK {
		for i, record := range user.Passkeys {
			if record.ID == passkeyID && passkeyID != "" {
				index = i
				break
			}
		}
	}
	if index < 0 {
		m.mu.Unlock()
		http.Redirect(w, r, "/account/2fa", http.StatusFound)
		return
	}
	name := user.Passkeys[index].Name
	user.Passkeys = append(user.Passkeys[:index:index], user.Passkeys[index+1:]...)
	user.UpdatedAt = now.Unix()
	m.deleteUserCeremoniesLocked(user.ID)
	m.dropRecoveryCodesWithoutFactorLocked(user)
	// Without any factor left an account that must have one starts over.
	required := m.secondFactorRequiredLocked(user) && !user.hasSecondFactor()
	if required {
		m.deleteUserSessionsLocked(user.ID, "")
	}
	if err := m.saveAndNotifyLocked(); err != nil {
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Unlock()

	log.Printf("passkey removed email=%q passkey=%q required=%t", identity.Email, name, required)
	if required {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account/2fa"), http.StatusFound)
		return
	}
	http.Redirect(w, r, "/account/2fa?notice=passkey-removed", http.StatusFound)
}

// passkeyConfirmBlock is the form that renews the second-factor
// confirmation with a passkey. Pages show it when .NeedPasskey is set.
const passkeyConfirmBlock = `
{{if .NeedPasskey}}
<form method="post" action="/account/2fa/passkey/confirm/finish" data-passkey="get" data-passkey-begin="/account/2fa/passkey/confirm/begin" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="passkey_response" value="">
  <input type="hidden" name="next" value="{{.PasskeyNext}}">
  <p class="hint">&Auml;nderungen an Passwort, Tokens und zweitem Faktor brauchen eine Best&auml;tigung mit dem zweiten Faktor, die h&ouml;chstens 10 Minuten alt ist.</p>
  {{if .CodeLabel}}<p class="hint">Ohne Passkey zur Hand gen&uuml;gt in den Formularen ein Code im Feld &bdquo;{{.CodeLabel}}&ldquo;.</p>{{end}}
  <p class="hint" data-passkey-error role="alert" hidden></p>
  <button type="submit" class="btn btn-sm" style="width:fit-content;">Mit Passkey best&auml;tigen</button>
</form>
{{end}}
`
