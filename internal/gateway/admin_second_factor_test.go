package gateway

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

func TestAuthConfigPassesTheSecondFactorSwitchOn(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.RequireSecondFactor = auth.SecondFactorAdmins
	if got := authConfigFor(cfg).RequireSecondFactor; got != auth.SecondFactorAdmins {
		t.Fatalf("the switch must reach the auth manager, got %q", got)
	}
}

// The second-factor pages are reachable through the gateway's router.
func TestSecondFactorPagesAreRouted(t *testing.T) {
	server := newTestServer(t)
	_, cookies := loginTestUser(t, server, "member@example.com")

	rec := browserRequest(server, http.MethodGet, "/account/2fa", cookies, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Zweiten Faktor einrichten") {
		t.Fatalf("expected the setup page: %d", rec.Code)
	}
	rec = browserRequest(server, http.MethodGet, "/account", cookies, nil)
	if !strings.Contains(rec.Body.String(), `href="/account/2fa"`) {
		t.Fatalf("the account page must link to the second factor")
	}
	// Without a pending login the login steps lead back to the login.
	for _, path := range []string{"/account/login/2fa", "/account/login/2fa/setup"} {
		rec = browserRequest(server, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/login" {
			t.Fatalf("%s without a pending login: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	for _, path := range []string{"/account/2fa/confirm", "/account/2fa/recovery", "/account/2fa/disable"} {
		rec = browserRequest(server, http.MethodGet, path, cookies, nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s must only take POST: %d", path, rec.Code)
		}
	}
}

func TestAdminSecondFactorResetNeedsAdminAndConfirmation(t *testing.T) {
	server := newTestServer(t)
	admin := adminTestSession(t, server)
	userID, member := loginTestUser(t, server, "member@example.com")

	// No factor yet: the reset says so instead of pretending.
	rec := browserRequest(server, http.MethodPost, "/admin/users/2fa/reset", admin, url.Values{"csrf_token": {adminTestCSRF}, "user_id": {userID}, "confirm_second_factor_reset": {"1"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("resetting without a factor: %d", rec.Code)
	}
	rec = browserRequest(server, http.MethodPost, "/admin/users/2fa/reset", admin, url.Values{"csrf_token": {adminTestCSRF}, "user_id": {userID}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Nicht zurueckgesetzt") {
		t.Fatalf("the reset needs the confirmation box: %d", rec.Code)
	}
	rec = browserRequest(server, http.MethodPost, "/admin/users/2fa/reset", member, url.Values{"csrf_token": {adminTestCSRF}, "user_id": {userID}, "confirm_second_factor_reset": {"1"}})
	if rec.Code == http.StatusFound && strings.HasPrefix(rec.Header().Get("Location"), "/admin") {
		t.Fatalf("a member must not reset factors: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = browserRequest(server, http.MethodGet, "/admin?tab=users&user="+userID, admin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Zweiter Faktor") {
		t.Fatalf("the user detail must show the second factor: %d", rec.Code)
	}
}

// testTOTP is a second implementation of RFC 6238 (SHA-1, 6 digits, 30 s),
// so the flow below does not check the gateway's code against itself.
func testTOTP(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	sum := mac.Sum(nil)
	off := int(sum[19] & 0xf)
	num := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1000000
	return fmt.Sprintf("%06d", num)
}

var setupSecretPattern = regexp.MustCompile(`<p class="mono"[^>]*>([A-Z2-7 ]+)</p>`)

// One pass through the browser flow at the router: set up the factor, sign
// in with both steps, and have an admin reset it.
func TestSecondFactorFlowThroughTheGateway(t *testing.T) {
	server := newTestServer(t)
	admin := adminTestSession(t, server)
	userID, cookies := loginTestUser(t, server, "member@example.com")
	csrf := &http.Cookie{Name: "__Host-mcp_gateway_csrf", Value: adminTestCSRF}

	rec := browserRequest(server, http.MethodGet, "/account/2fa", cookies, nil)
	match := setupSecretPattern.FindStringSubmatch(rec.Body.String())
	if match == nil {
		t.Fatalf("no secret on the setup page: %d", rec.Code)
	}
	secret := strings.ReplaceAll(match[1], " ", "")
	rec = browserRequest(server, http.MethodPost, "/account/2fa/confirm", cookies, url.Values{"csrf_token": {adminTestCSRF}, "code": {testTOTP(t, secret, time.Now())}, "current_password": {"super-secret-password"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Wiederherstellungscodes") {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}

	// A new login stops after the password.
	rec = browserRequest(server, http.MethodPost, "/account/login", []*http.Cookie{csrf}, url.Values{"csrf_token": {adminTestCSRF}, "email": {"member@example.com"}, "password": {"super-secret-password"}, "next": {"/account"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account/login/2fa" {
		t.Fatalf("password step: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	halfway := append(rec.Result().Cookies(), csrf)
	if probe := browserRequest(server, http.MethodGet, "/account", halfway, nil); probe.Code != http.StatusFound {
		t.Fatalf("the account page must not open after the password alone: %d", probe.Code)
	}
	// The code of the next step: the one of the current step was used for
	// the setup and works once.
	rec = browserRequest(server, http.MethodPost, "/account/login/2fa", halfway, url.Values{"csrf_token": {adminTestCSRF}, "code": {testTOTP(t, secret, time.Now().Add(30*time.Second))}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account" {
		t.Fatalf("code step: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	signedIn := append(rec.Result().Cookies(), csrf)
	if probe := browserRequest(server, http.MethodGet, "/account", signedIn, nil); probe.Code != http.StatusOK || !strings.Contains(probe.Body.String(), "Wiederherstellungscodes &uuml;brig") {
		t.Fatalf("expected the account page with the factor shown: %d", probe.Code)
	}

	rec = browserRequest(server, http.MethodPost, "/admin/users/2fa/reset", admin, url.Values{"csrf_token": {adminTestCSRF}, "user_id": {userID}, "confirm_second_factor_reset": {"1"}})
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/admin") {
		t.Fatalf("admin reset: %d %s", rec.Code, rec.Body.String())
	}
	if probe := browserRequest(server, http.MethodGet, "/account", signedIn, nil); probe.Code != http.StatusFound {
		t.Fatalf("the reset must sign the user out: %d", probe.Code)
	}
	rec = browserRequest(server, http.MethodPost, "/account/login", []*http.Cookie{csrf}, url.Values{"csrf_token": {adminTestCSRF}, "email": {"member@example.com"}, "password": {"super-secret-password"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/account" {
		t.Fatalf("after the reset the password alone signs in: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPasskeyRoutesAreWired(t *testing.T) {
	server := newTestServer(t)
	rec := browserRequest(server, http.MethodGet, "/account/passkey.js", nil, nil)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("script: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, path := range []string{
		"/account/login/2fa/passkey/begin",
		"/account/login/2fa/setup/passkey/begin",
		"/account/2fa/passkey/register/begin",
		"/account/2fa/passkey/confirm/begin",
	} {
		// Signed out and without a CSRF cookie the answer is a refusal as
		// JSON, not the catalog or a 404.
		rec := browserRequest(server, http.MethodPost, path, nil, url.Values{})
		if rec.Code != http.StatusBadRequest || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s: %d %q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	for _, path := range []string{
		"/account/login/2fa/passkey/finish",
		"/account/login/2fa/setup/passkey/finish",
		"/account/2fa/passkey/register/finish",
		"/account/2fa/passkey/confirm/finish",
		"/account/2fa/passkey/delete",
	} {
		rec := browserRequest(server, http.MethodPost, path, nil, url.Values{})
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/account/login") {
			t.Fatalf("%s signed out: %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
}
