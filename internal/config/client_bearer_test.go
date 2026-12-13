package config

import "testing"

func TestClientUpstreamBearerRulesValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []RouteClientBearer
		ok    bool
	}{
		{"host", []RouteClientBearer{{RedirectHost: " Claude.AI ", Key: "A"}}, true},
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

func TestClientUpstreamBearerSecretKeyMatching(t *testing.T) {
	route := Route{ClientUpstreamBearerKeys: []RouteClientBearer{
		{RedirectHost: "claude.ai", Key: "FIRST"},
		{RedirectHost: "claude.ai", Key: "SECOND"},
		{RedirectHost: "chatgpt.com", Key: "CODEX"},
	}}
	if key, configured, matched := route.ClientUpstreamBearerSecretKey([]string{"https://claude.ai/cb"}); key != "FIRST" || !configured || !matched {
		t.Fatalf("got %q %v %v", key, configured, matched)
	}
	if key, _, _ := route.ClientUpstreamBearerSecretKey([]string{"https://ChatGPT.com/cb", "https://chatgpt.com/other"}); key != "CODEX" {
		t.Fatalf("got %q", key)
	}
	if _, configured, matched := route.ClientUpstreamBearerSecretKey(nil); !configured || matched {
		t.Fatal("no redirect URIs must not match a host rule")
	}
	if _, configured, _ := (Route{}).ClientUpstreamBearerSecretKey(nil); configured {
		t.Fatal("route without rules must report configured=false")
	}
	if _, _, matched := route.ClientUpstreamBearerSecretKey([]string{"https://user@claude.ai/cb"}); matched {
		t.Fatal("userinfo must not match")
	}
	if _, _, matched := route.ClientUpstreamBearerSecretKey([]string{"https://claude.ai:8443/cb"}); matched {
		t.Fatal("port must not match")
	}
	if _, _, matched := route.ClientUpstreamBearerSecretKey([]string{"http://claude.ai/cb"}); matched {
		t.Fatal("http must not match a host rule")
	}
}
