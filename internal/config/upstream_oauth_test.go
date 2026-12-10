package config

import (
	"strings"
	"testing"
)

func TestUpstreamOAuthRouteRoundTrip(t *testing.T) {
	routes, err := ParseRoutesPayload([]byte(`
routes:
  - id: notion
    path_prefix: /notion
    upstream: https://mcp.notion.com
    upstream_oauth:
      enabled: true
      scope: "  read   write "
  - id: plain
    path_prefix: /plain
    upstream: http://plain:8080
    upstream_oauth:
      enabled: false
`))
	if err != nil {
		t.Fatalf("parse routes: %v", err)
	}
	if !routes[0].UsesUpstreamOAuth() || routes[0].UpstreamOAuth.Scope != "read write" {
		t.Fatalf("upstream oauth not parsed: %+v", routes[0].UpstreamOAuth)
	}
	if routes[1].UsesUpstreamOAuth() || routes[1].UpstreamOAuth != nil {
		t.Fatalf("an empty, disabled upstream_oauth block should be dropped: %+v", routes[1].UpstreamOAuth)
	}

	payload, err := MarshalRoutesPayload(routes)
	if err != nil {
		t.Fatalf("marshal routes: %v", err)
	}
	if strings.Count(string(payload), "upstream_oauth") != 1 {
		t.Fatalf("expected exactly one upstream_oauth block:\n%s", payload)
	}
	again, err := ParseRoutesPayload(payload)
	if err != nil || !again[0].UsesUpstreamOAuth() {
		t.Fatalf("round trip lost upstream oauth: %v %+v", err, again)
	}

	cloned := cloneRoutes(routes)
	cloned[0].UpstreamOAuth.Scope = "changed"
	if routes[0].UpstreamOAuth.Scope != "read write" {
		t.Fatalf("cloneRoutes shares the upstream oauth settings")
	}
}

func TestUpstreamOAuthRouteValidation(t *testing.T) {
	cases := map[string]string{
		"pass_authorization_header": `
routes:
  - id: notion
    path_prefix: /notion
    upstream: https://mcp.notion.com
    pass_authorization_header: true
    upstream_oauth:
      enabled: true
`,
		"only available for http": `
routes:
  - id: local
    path_prefix: /local
    transport: stdio
    stdio:
      command: /tools/example
    upstream_oauth:
      enabled: true
`,
	}
	for want, payload := range cases {
		if _, err := ParseRoutesPayload([]byte(payload)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected an error naming %q, got %v", want, err)
		}
	}
}
