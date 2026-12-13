package config

import "testing"

func TestClientUpstreamBearerRulesValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []RouteClientBearer
		ok    bool
	}{
		{"host", []RouteClientBearer{{RedirectHost: " Claude.AI ", Key: "A"}}, true},
		{"name", []RouteClientBearer{{ClientName: "Claude Code", Key: "A"}}, true},
		{"both", []RouteClientBearer{{RedirectHost: "claude.ai", ClientName: "x", Key: "A"}}, false},
		{"none", []RouteClientBearer{{Key: "A"}}, false},
		{"bad key", []RouteClientBearer{{RedirectHost: "claude.ai", Key: "a-b"}}, false},
		{"url instead of host", []RouteClientBearer{{RedirectHost: "https://claude.ai", Key: "A"}}, false},
		{"port", []RouteClientBearer{{RedirectHost: "claude.ai:443", Key: "A"}}, false},
		{"localhost", []RouteClientBearer{{RedirectHost: "localhost", Key: "A"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := Route{ID: "gitea", Upstream: "http://gitea-mcp:8080", ClientUpstreamBearerKeys: tc.rules}
			err := normalizeRoute(&route)
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v, want ok=%v", err, tc.ok)
			}
			if tc.ok && tc.rules[0].RedirectHost != "" && route.ClientUpstreamBearerKeys[0].RedirectHost != "claude.ai" {
				t.Fatalf("host not normalized: %q", route.ClientUpstreamBearerKeys[0].RedirectHost)
			}
		})
	}
}

func TestClientUpstreamBearerSecretKeyFirstMatchWins(t *testing.T) {
	route := Route{ClientUpstreamBearerKeys: []RouteClientBearer{
		{ClientName: "Claude", Key: "BY_NAME"},
		{RedirectHost: "claude.ai", Key: "BY_HOST"},
	}}
	if key, configured, matched := route.ClientUpstreamBearerSecretKey("claude", []string{"https://claude.ai/cb"}); key != "BY_NAME" || !configured || !matched {
		t.Fatalf("got %q %v %v", key, configured, matched)
	}
	if _, configured, matched := route.ClientUpstreamBearerSecretKey("x", nil); !configured || matched {
		t.Fatal("no redirect URIs must not match a host rule")
	}
	if _, configured, _ := (Route{}).ClientUpstreamBearerSecretKey("x", nil); configured {
		t.Fatal("route without rules must report configured=false")
	}
	if _, _, matched := route.ClientUpstreamBearerSecretKey("y", []string{"https://user@claude.ai/cb"}); matched {
		t.Fatal("userinfo must not match")
	}
	if _, _, matched := route.ClientUpstreamBearerSecretKey("y", []string{"http://claude.ai/cb"}); matched {
		t.Fatal("http must not match a host rule")
	}
}
