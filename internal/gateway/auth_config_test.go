package gateway

import (
	"testing"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

// The gateway setting says "allow", the auth manager's says "require", so
// the translation must turn it around.
func TestAuthConfigTurnsThePersonalTokenSwitchAround(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.AllowUnboundPersonalTokens = true
	if authConfigFor(cfg).RequireBoundPersonalTokens {
		t.Fatalf("allowing old personal tokens must not require a route list")
	}
	cfg.Auth.AllowUnboundPersonalTokens = false
	if !authConfigFor(cfg).RequireBoundPersonalTokens {
		t.Fatalf("not allowing old personal tokens must require a route list")
	}
	cfg.Auth.AllowUnboundTokens = true
	if !authConfigFor(cfg).AllowUnboundTokens {
		t.Fatalf("the OAuth switch must be passed on unchanged")
	}
}

// A route-bound personal token opens its own route and nothing else, at the
// proxy and in the route list.
func TestRouteBoundPersonalTokenAtTheGateway(t *testing.T) {
	server := accountRoutesTestServer(t)
	user, err := server.authManager.CreateUser("member@example.com", "super-secret-password", false)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	token, _, err := server.authManager.CreatePersonalAccessToken(user.ID, "test", 0, "https://mcp.example.com/open/mcp")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	_, ids := decodeAccountRoutes(t, accountRoutesRequest(server, token, nil, ""))
	if len(ids) != 1 || ids[0] != "open" {
		t.Fatalf("the route list must show only the token's route, got %v", ids)
	}
	if _, err := server.authManager.ValidateAccessToken(token, server.absoluteURL("/team/mcp")); err == nil {
		t.Fatalf("the token must not be valid on another route the user may use")
	}
	if _, err := server.authManager.ValidateAccessToken(token, server.cfg.PublicBaseURL); err == nil {
		t.Fatalf("the token must not be valid for the gateway as a whole")
	}
}
