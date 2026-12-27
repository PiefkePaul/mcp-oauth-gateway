package config

import (
	"path/filepath"
	"testing"
	"time"
)

// Admin sessions last 7 days and the admin area asks again after 12 hours
// unless the environment says otherwise.
func TestAdminSessionSettingsReadTheEnv(t *testing.T) {
	t.Setenv("MCP_GATEWAY_PUBLIC_BASE_URL", "https://mcp.example.com")
	t.Setenv("MCP_GATEWAY_AUTH_MASTER_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	t.Setenv("MCP_GATEWAY_ROUTES_PATH", filepath.Join(t.TempDir(), "routes.yaml"))
	t.Setenv("MCP_GATEWAY_AUTH_STORE_PATH", filepath.Join(t.TempDir(), "auth-store.enc"))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Auth.SessionTTL != 30*24*time.Hour || cfg.Auth.AdminSessionTTL != 7*24*time.Hour || cfg.Auth.AdminReconfirmAfter != 12*time.Hour {
		t.Fatalf("defaults: %s, %s, %s", cfg.Auth.SessionTTL, cfg.Auth.AdminSessionTTL, cfg.Auth.AdminReconfirmAfter)
	}

	t.Setenv("MCP_GATEWAY_ADMIN_SESSION_TTL", "24h")
	for env, want := range map[string]time.Duration{"4h": 4 * time.Hour, "off": 0, " OFF ": 0, "0": 0, "nonsense": 12 * time.Hour} {
		t.Setenv("MCP_GATEWAY_ADMIN_RECONFIRM_AFTER", env)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("load with %q: %v", env, err)
		}
		if cfg.Auth.AdminSessionTTL != 24*time.Hour || cfg.Auth.AdminReconfirmAfter != want {
			t.Fatalf("MCP_GATEWAY_ADMIN_RECONFIRM_AFTER=%q: got %s and %s, want %s", env, cfg.Auth.AdminSessionTTL, cfg.Auth.AdminReconfirmAfter, want)
		}
	}
}
