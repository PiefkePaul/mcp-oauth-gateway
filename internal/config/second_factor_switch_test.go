package config

import (
	"path/filepath"
	"testing"
)

// Nobody is forced into a second factor by default, and a typo in the
// setting stops the start instead of quietly meaning "off".
func TestRequireSecondFactorReadsTheEnvAndRefusesTypos(t *testing.T) {
	t.Setenv("MCP_GATEWAY_PUBLIC_BASE_URL", "https://mcp.example.com")
	t.Setenv("MCP_GATEWAY_AUTH_MASTER_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	t.Setenv("MCP_GATEWAY_ROUTES_PATH", filepath.Join(t.TempDir(), "routes.yaml"))
	t.Setenv("MCP_GATEWAY_AUTH_STORE_PATH", filepath.Join(t.TempDir(), "auth-store.enc"))

	for env, want := range map[string]string{"": "off", "off": "off", "admins": "admins", "ALL": "all", " Admins ": "admins"} {
		t.Setenv("MCP_GATEWAY_REQUIRE_2FA", env)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("load with %q: %v", env, err)
		}
		if cfg.Auth.RequireSecondFactor != want {
			t.Fatalf("MCP_GATEWAY_REQUIRE_2FA=%q: got %q, want %q", env, cfg.Auth.RequireSecondFactor, want)
		}
	}
	for _, env := range []string{"admin", "true", "on"} {
		t.Setenv("MCP_GATEWAY_REQUIRE_2FA", env)
		if _, err := Load(); err == nil {
			t.Fatalf("MCP_GATEWAY_REQUIRE_2FA=%q must be refused", env)
		}
	}
}
