package auth

import (
	"net/http"
	"net/url"
	"time"
)

// defaultConfirmNext is where the confirmation page sends the browser when
// the request names no valid target.
const defaultConfirmNext = "/admin"

// AdminConfirmationNeeded reports whether the admin area has to ask this
// session for the second factor again: the account has one and the
// session's last check is older than AdminReconfirmAfter. Accounts without
// a second factor have nothing to confirm with and pass.
func (m *Manager) AdminConfirmationNeeded(r *http.Request, identity *Identity) bool {
	if identity == nil || m.cfg.AdminReconfirmAfter <= 0 {
		return false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[identity.UserID]
	if !ok || !user.hasSecondFactor() {
		return false
	}
	return !m.sessionSecondFactorWithinLocked(r, now, m.cfg.AdminReconfirmAfter)
}

// ConfirmURL is the address of the confirmation page that leads back to
// next afterwards.
func ConfirmURL(next string) string {
	next = sanitizeNext(next)
	if next == "" {
		next = defaultConfirmNext
	}
	return "/account/confirm?next=" + url.QueryEscape(next)
}

// HandleAccountConfirm asks a signed-in user for the second factor again
// and then sends the browser on to next. The admin area leads here when the
// session's last check is too old. A code from the app, a recovery code or
// a passkey all count.
func (m *Manager) HandleAccountConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
	}
	next := sanitizeNext(r.FormValue("next"))
	if next == "" {
		next = defaultConfirmNext
	}
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape(next), http.StatusFound)
		return
	}
	state := m.secondFactorStatus(identity.UserID)
	if !state.Any {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	if r.Method == http.MethodGet {
		m.renderAccountConfirm(w, r, identity, state, next, "", http.StatusOK)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	if r.FormValue("passkey_response") != "" {
		if status, message := m.confirmWithPasskey(r, identity); message != "" {
			if status == http.StatusInternalServerError {
				http.Error(w, message, status)
				return
			}
			m.renderAccountConfirm(w, r, identity, state, next, message, status)
			return
		}
	} else if err := m.checkSecondFactorCode(r, identity); err != nil {
		m.renderAccountConfirm(w, r, identity, state, next, err.Error(), http.StatusOK)
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func (m *Manager) renderAccountConfirm(w http.ResponseWriter, r *http.Request, identity *Identity, state SecondFactorStatus, next, errText string, status int) {
	passkeys := m.passkeysAvailable() && len(state.Passkeys) > 0
	renderHTMLStatus(w, status, accountConfirmTemplate, map[string]any{
		"CSRFToken":     m.ensureCSRFCookie(w, r),
		"Email":         identity.Email,
		"HasApp":        state.Enabled,
		"HasPasskey":    passkeys,
		"PasskeyScript": passkeys,
		"Next":          next,
		"Error":         errText,
		"Title":         m.cfg.PortalTitle,
	})
}

const accountConfirmTemplate = `
{{define "body"}}
<div>
  <h1>Best&auml;tigung</h1>
  <p class="muted" style="margin-top:.3rem;">Angemeldet als <strong>{{.Email}}</strong>. Die letzte Best&auml;tigung mit dem zweiten Faktor liegt zu lange zur&uuml;ck. Bitte best&auml;tige erneut, dann geht es weiter.</p>
</div>
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
{{if .HasPasskey}}
<form method="post" action="/account/confirm" data-passkey="get" data-passkey-begin="/account/2fa/passkey/confirm/begin" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="next" value="{{.Next}}">
  <input type="hidden" name="passkey_response" value="">
  <p class="hint" data-passkey-error role="alert" hidden></p>
  <button type="submit" class="btn btn-primary" style="justify-content:center;">Mit Passkey best&auml;tigen</button>
</form>
{{end}}
<form method="post" action="/account/confirm" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="next" value="{{.Next}}">
  <div class="field" style="margin-top:0;">
    <label for="second_factor_code">{{if .HasApp}}Code{{else}}Wiederherstellungscode{{end}}</label>
    <input id="second_factor_code" name="second_factor_code" type="text" {{if .HasApp}}inputmode="numeric" {{end}}autocomplete="one-time-code" required{{if not .HasPasskey}} autofocus{{end}}>
    <p class="hint">{{if .HasApp}}Code aus der Authenticator-App. Ohne Zugriff auf die App gilt hier auch ein Wiederherstellungscode, jeder einmal.{{else}}Ohne Zugriff auf den Passkey gilt hier ein Wiederherstellungscode, jeder einmal.{{end}}</p>
  </div>
  <button type="submit" class="btn{{if not .HasPasskey}} btn-primary{{end}}" style="justify-content:center; margin-top:.4rem;">{{if .HasApp}}Mit Code best&auml;tigen{{else}}Mit Wiederherstellungscode best&auml;tigen{{end}}</button>
</form>
<p class="hint"><a href="/account">Zur&uuml;ck zum Konto</a></p>
{{end}}
`
