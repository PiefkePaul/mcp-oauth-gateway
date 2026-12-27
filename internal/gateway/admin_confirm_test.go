package gateway

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

func TestAuthConfigPassesTheAdminSessionSettingsOn(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.AdminSessionTTL = 7 * 24 * time.Hour
	cfg.Auth.AdminReconfirmAfter = 12 * time.Hour
	got := authConfigFor(cfg)
	if got.AdminSessionTTL != 7*24*time.Hour || got.AdminReconfirmAfter != 12*time.Hour {
		t.Fatalf("the settings must reach the auth manager, got %s and %s", got.AdminSessionTTL, got.AdminReconfirmAfter)
	}
}

// The admin area sends a session with an old second-factor check to the
// confirmation page, for page views and for forms, and carries a form out
// only after the check.
func TestAdminAreaLeadsToTheConfirmationPage(t *testing.T) {
	cfg := &config.Config{PublicBaseURL: "https://mcp.example.com"}
	manager, err := auth.NewManager(auth.Config{
		StorePath:            filepath.Join(t.TempDir(), "auth-store.enc"),
		MasterKey:            []byte("0123456789abcdef0123456789abcdef"),
		AccessTokenTTL:       time.Hour,
		RefreshTokenTTL:      24 * time.Hour,
		AuthorizationCodeTTL: 10 * time.Minute,
		SessionTTL:           24 * time.Hour,
		// Short enough for the test to wait it out.
		AdminReconfirmAfter: 2 * time.Second,
		PublicBaseURL:       cfg.PublicBaseURL,
		PortalTitle:         "MCP Gateway",
	})
	if err != nil {
		t.Fatalf("create auth manager: %v", err)
	}
	server, err := New(cfg, manager)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	admin := adminTestSession(t, server)

	// Without a factor nothing is asked.
	if rec := browserRequest(server, http.MethodGet, "/admin?tab=users", admin, nil); rec.Code != http.StatusOK {
		t.Fatalf("admin without a factor: %d", rec.Code)
	}

	rec := browserRequest(server, http.MethodGet, "/account/2fa", admin, nil)
	match := setupSecretPattern.FindStringSubmatch(rec.Body.String())
	if match == nil {
		t.Fatalf("no secret on the setup page: %d", rec.Code)
	}
	secret := strings.ReplaceAll(match[1], " ", "")
	rec = browserRequest(server, http.MethodPost, "/account/2fa/confirm", admin, url.Values{"code": {testTOTP(t, secret, time.Now())}, "current_password": {"super-secret-password"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}
	// The setup counted as a check.
	if rec := browserRequest(server, http.MethodGet, "/admin?tab=users", admin, nil); rec.Code != http.StatusOK {
		t.Fatalf("right after the setup the admin area must open: %d", rec.Code)
	}
	time.Sleep(2100 * time.Millisecond)

	rec = browserRequest(server, http.MethodGet, "/admin?tab=users", admin, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/confirm?next=%2Fadmin%3Ftab%3Dusers" {
		t.Fatalf("page view: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = browserRequest(server, http.MethodPost, "/admin/users/create", admin, url.Values{"email": {"new@example.com"}, "password": {"super-secret-password"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/confirm?next=%2Fadmin" {
		t.Fatalf("form: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, user := range server.authManager.ListUsers() {
		if user.Email == "new@example.com" {
			t.Fatalf("the form must not be carried out before the check")
		}
	}

	rec = browserRequest(server, http.MethodGet, "/account/confirm?next=%2Fadmin%3Ftab%3Dusers", admin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="second_factor_code"`) {
		t.Fatalf("the confirmation page must be routed: %d", rec.Code)
	}
	// The code of the next step: the current one was used for the setup.
	rec = browserRequest(server, http.MethodPost, "/account/confirm", admin, url.Values{"next": {"/admin?tab=users"}, "second_factor_code": {testTOTP(t, secret, time.Now().Add(30*time.Second))}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin?tab=users" {
		t.Fatalf("confirmation: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if rec := browserRequest(server, http.MethodGet, "/admin?tab=users", admin, nil); rec.Code != http.StatusOK {
		t.Fatalf("after the check the admin area must open: %d", rec.Code)
	}
}
