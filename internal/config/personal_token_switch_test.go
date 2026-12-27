package config

import (
	"path/filepath"
	"testing"
)

// Old personal tokens without a route list stay valid by default, so that a
// deploy does not break them. The operator switches that off on purpose.
func TestAllowUnboundPersonalTokensDefaultsToTrueAndReadsTheEnv(t *testing.T) {
	t.Setenv("MCP_GATEWAY_PUBLIC_BASE_URL", "https://mcp.example.com")
	t.Setenv("MCP_GATEWAY_AUTH_MASTER_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	t.Setenv("MCP_GATEWAY_ROUTES_PATH", filepath.Join(t.TempDir(), "routes.yaml"))
	t.Setenv("MCP_GATEWAY_AUTH_STORE_PATH", filepath.Join(t.TempDir(), "auth-store.enc"))

	for _, tc := range []struct {
		env  string
		want bool
	}{{"", true}, {"true", true}, {"false", false}, {"0", false}} {
		t.Setenv("MCP_GATEWAY_ALLOW_UNBOUND_PERSONAL_TOKENS", tc.env)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("load with %q: %v", tc.env, err)
		}
		if cfg.Auth.AllowUnboundPersonalTokens != tc.want {
			t.Fatalf("MCP_GATEWAY_ALLOW_UNBOUND_PERSONAL_TOKENS=%q: got %t, want %t", tc.env, cfg.Auth.AllowUnboundPersonalTokens, tc.want)
		}
	}
}
