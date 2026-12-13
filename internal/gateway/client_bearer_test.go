package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

const (
	claudeBearer = "claude-bearer-1a2b3c"
	codexBearer  = "codex-bearer-4d5e6f"
	sharedBearer = "shared-bearer-778899"
)

func registerTestClient(t *testing.T, server *Server, name string, redirectURIs ...string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"client_name":                name,
		"redirect_uris":              redirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	})
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/register", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("register %s: %d %s", name, rec.Code, rec.Body.String())
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ClientID == "" {
		t.Fatalf("register %s: %v %s", name, err, rec.Body.String())
	}
	return out.ClientID
}

func clientRulesFixture(t *testing.T, content string) routeSecretsFixture {
	t.Helper()
	f := newRouteSecretsFixture(t, content, false)
	routes := f.server.routesSnapshot()
	routes[0].ClientUpstreamBearerKeys = []config.RouteClientBearer{
		{RedirectHost: "claude.ai", Key: "GITEA_AGENT_CLAUDE"},
		{RedirectHost: "chatgpt.com", Key: "GITEA_AGENT_CODEX"},
		{ClientName: "Claude Code", Key: "GITEA_AGENT_CLAUDE"},
		{ClientName: "Codex", Key: "GITEA_AGENT_CODEX"},
	}
	if err := config.NormalizeRoute(&routes[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.server.replaceRoutes(routes); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestClientRulesPickTheBearerPerClient(t *testing.T) {
	logs := captureGatewayLog(t)
	f := clientRulesFixture(t, "GERMAN_LEGAL_MCP='"+sharedBearer+"'\nGITEA_AGENT_CLAUDE='"+claudeBearer+"'\nGITEA_AGENT_CODEX='"+codexBearer+"'\n")
	route := f.server.routesSnapshot()[0]
	for _, tc := range []struct {
		name, clientName string
		redirects        []string
		want, source     string
	}{
		{"claude.ai", "Claude", []string{"https://claude.ai/api/mcp/auth_callback"}, claudeBearer, bearerSourceClient},
		{"chatgpt", "ChatGPT", []string{"https://chatgpt.com/connector_platform_oauth_redirect"}, codexBearer, bearerSourceClient},
		{"claude code", "claude code", []string{"http://localhost:53682/callback"}, claudeBearer, bearerSourceClient},
		{"codex cli", "Codex", []string{"http://127.0.0.1:1455/auth/callback"}, codexBearer, bearerSourceClient},
		{"mixed redirects do not match the host rule", "Other", []string{"https://claude.ai/cb", "https://evil.example/cb"}, "", bearerSourceMissing},
		{"subdomain does not match", "Other", []string{"https://x.claude.ai/cb"}, "", bearerSourceMissing},
		{"unknown client gets nothing, not the shared bearer", "Some Tool", []string{"https://tool.example/cb"}, "", bearerSourceMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientID := registerTestClient(t, f.server, tc.clientName, tc.redirects...)
			token, source := f.server.resolveUpstreamBearer(route, &auth.Identity{UserID: f.user.ID, ClientID: clientID})
			if token != tc.want || source != tc.source {
				t.Fatalf("got %q/%q, want %q/%q", token, source, tc.want, tc.source)
			}
		})
	}
	// A personal token has no OAuth client: not forwarded either.
	if rec := f.call(t); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("personal token on a route with client rules: %d %s", rec.Code, rec.Body.String())
	}
	if len(f.seen()) != 0 {
		t.Fatalf("the upstream must not be called, saw %v", f.seen())
	}
	text := logs.String()
	for _, secret := range []string{claudeBearer, codexBearer, sharedBearer} {
		if strings.Contains(text, secret) {
			t.Fatalf("log contains a bearer value")
		}
	}
	if !strings.Contains(text, `client_name="Some Tool" redirect_hosts="https://tool.example"`) {
		t.Fatalf("log should name the unmatched client, got:\n%s", text)
	}
}

func TestClientRuleWithMissingFileEntryIsNotForwarded(t *testing.T) {
	f := clientRulesFixture(t, "GERMAN_LEGAL_MCP='"+sharedBearer+"'\nGITEA_AGENT_CLAUDE='"+claudeBearer+"'\n")
	route := f.server.routesSnapshot()[0]
	clientID := registerTestClient(t, f.server, "ChatGPT", "https://chatgpt.com/cb")
	if token, source := f.server.resolveUpstreamBearer(route, &auth.Identity{ClientID: clientID}); token != "" || source != bearerSourceMissing {
		t.Fatalf("got %q/%q", token, source)
	}
	// Rotation: once the entry shows up in the file it is used without restart.
	if err := os.WriteFile(f.path, []byte("GITEA_AGENT_CLAUDE='"+claudeBearer+"'\nGITEA_AGENT_CODEX='"+codexBearer+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.server.routeSecrets.Reload()
	if token, _ := f.server.resolveUpstreamBearer(route, &auth.Identity{ClientID: clientID}); token != codexBearer {
		t.Fatalf("after reload got %q", token)
	}
}

func TestRoutesWithoutClientRulesAreUnchanged(t *testing.T) {
	f := newRouteSecretsFixture(t, "GERMAN_LEGAL_MCP='"+fileBearer+"'\n", false)
	clientID := registerTestClient(t, f.server, "Claude", "https://claude.ai/cb")
	if token, source := f.server.resolveUpstreamBearer(f.server.routesSnapshot()[0], &auth.Identity{ClientID: clientID}); token != fileBearer || source != bearerSourceFile {
		t.Fatalf("got %q/%q", token, source)
	}
}

func TestClientRuleKeyMustNotBeAnotherRoutesKey(t *testing.T) {
	f := newRouteSecretsFixture(t, "", false)
	routes := f.server.routesSnapshot()
	other := config.Route{ID: "gitea", DisplayName: "Gitea", PathPrefix: "/gitea", Upstream: routes[0].Upstream, UpstreamMCPPath: "/mcp",
		ClientUpstreamBearerKeys: []config.RouteClientBearer{{RedirectHost: "claude.ai", Key: "GERMAN_LEGAL_MCP"}}}
	if err := config.NormalizeRoute(&other); err != nil {
		t.Fatal(err)
	}
	if err := f.server.replaceRoutes(append(routes, other)); err == nil || !strings.Contains(err.Error(), "GERMAN_LEGAL_MCP") {
		t.Fatalf("expected a key collision error, got %v", err)
	}
}

func TestPreserveKeepsClientRulesOnAdminSave(t *testing.T) {
	existing := config.Route{ID: "gitea", Transport: "http", ClientUpstreamBearerKeys: []config.RouteClientBearer{{RedirectHost: "claude.ai", Key: "A"}}}
	saved := config.Route{ID: "gitea", Transport: "stdio"}
	preserveRouteFieldsNotInForm(existing, &saved)
	if len(saved.ClientUpstreamBearerKeys) != 1 || saved.ClientUpstreamBearerKeys[0].Key != "A" {
		t.Fatalf("client rules dropped: %+v", saved.ClientUpstreamBearerKeys)
	}
}
