package config

import (
	"strings"
	"testing"
)

func externalOriginRoute(upstream, oauth string) string {
	return `
routes:
  - id: secrets-manager
    path_prefix: /secrets
    upstream: ` + upstream + `
    upstream_mcp_path: /api/mcp
    upstream_oauth:
` + oauth
}

func TestUpstreamOAuthExternalOriginIsNormalized(t *testing.T) {
	for raw, want := range map[string]string{
		"https://dienst.lan.example:8443": "https://dienst.lan.example:8443",
		"HTTPS://Dienst.LAN.example:8443": "https://dienst.lan.example:8443",
		"https://dienst.lan.example:443":  "https://dienst.lan.example",
		"https://dienst.lan.example":      "https://dienst.lan.example",
		"https://192.0.2.10:40080":        "https://192.0.2.10:40080",
		"https://[2001:db8::1]:8443":      "https://[2001:db8::1]:8443",
		"https://[2001:db8::1]:443":       "https://[2001:db8::1]",
	} {
		routes, err := ParseRoutesPayload([]byte(externalOriginRoute("http://dienst-backend:8080", `
      enabled: true
      external_origin: "`+raw+`"
      client_id: gateway
      client_secret_key: SECRETS_MANAGER_OAUTH_CLIENT_SECRET
      token_endpoint_auth_method: client_secret_post
`)))
		if err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		oauth := routes[0].UpstreamOAuth
		if oauth.ExternalOrigin != want || routes[0].UpstreamOAuthExternalOrigin() != want {
			t.Errorf("%s: normalized to %q, want %q", raw, oauth.ExternalOrigin, want)
		}
		if oauth.EffectiveTokenEndpointAuthMethod() != UpstreamOAuthAuthPost || routes[0].UpstreamOAuthClientSecretKey() != "SECRETS_MANAGER_OAUTH_CLIENT_SECRET" {
			t.Errorf("%s: client settings lost: %+v", raw, oauth)
		}
		payload, err := MarshalRoutesPayload(routes)
		if err != nil || !strings.Contains(string(payload), "external_origin: "+want) {
			t.Errorf("%s: not written back: %v\n%s", raw, err, payload)
		}
	}

	// An https upstream on the same host is fine as long as the port differs.
	if _, err := ParseRoutesPayload([]byte(externalOriginRoute("https://dienst.lan.example:9000", "      enabled: true\n      external_origin: https://dienst.lan.example\n"))); err != nil {
		t.Errorf("same host, other port: %v", err)
	}
	// Basic is the default for a confidential client.
	if (RouteUpstreamOAuth{ClientSecretKey: "X"}).EffectiveTokenEndpointAuthMethod() != UpstreamOAuthAuthBasic {
		t.Errorf("default token endpoint auth method is not client_secret_basic")
	}
}

func TestUpstreamOAuthExternalOriginValidation(t *testing.T) {
	cases := []struct {
		name, upstream, oauth, want string
	}{
		{"http", "http://dienst-backend:8080", "      enabled: true\n      external_origin: http://dienst.lan.example:8443\n", "must use https"},
		{"path", "http://dienst-backend:8080", "      enabled: true\n      external_origin: https://dienst.lan.example:8443/api\n", "without path"},
		{"trailing slash", "http://dienst-backend:8080", "      enabled: true\n      external_origin: https://dienst.lan.example:8443/\n", "without path"},
		{"query", "http://dienst-backend:8080", "      enabled: true\n      external_origin: \"https://dienst.lan.example:8443?x=1\"\n", "without path"},
		{"fragment", "http://dienst-backend:8080", "      enabled: true\n      external_origin: \"https://dienst.lan.example:8443#x\"\n", "without path"},
		{"user info", "http://dienst-backend:8080", "      enabled: true\n      external_origin: https://user@dienst.lan.example:8443\n", "user info"},
		{"no host", "http://dienst-backend:8080", "      enabled: true\n      external_origin: dienst.lan.example\n", "must be an origin"},
		{"same as upstream", "https://dienst.lan.example:8443", "      enabled: true\n      external_origin: https://dienst.lan.example:8443\n", "must differ"},
		{"same as upstream with default port", "https://Dienst.lan.example", "      enabled: true\n      external_origin: https://dienst.lan.example:443\n", "must differ"},
		{"base path", "http://dienst-backend:8080/base", "      enabled: true\n      external_origin: https://dienst.lan.example:8443\n", "base path"},
		{"not enabled", "http://dienst-backend:8080", "      enabled: false\n      external_origin: https://dienst.lan.example:8443\n", "needs upstream_oauth.enabled"},
		{"secret key without client", "http://dienst-backend:8080", "      enabled: true\n      client_secret_key: SECRET\n", "needs upstream_oauth.client_id"},
		{"secret key with bad characters", "http://dienst-backend:8080", "      enabled: true\n      client_id: gateway\n      client_secret_key: my-secret\n", "may only contain"},
		{"auth method without secret key", "http://dienst-backend:8080", "      enabled: true\n      client_id: gateway\n      token_endpoint_auth_method: client_secret_basic\n", "needs upstream_oauth.client_secret_key"},
		{"unknown auth method", "http://dienst-backend:8080", "      enabled: true\n      client_id: gateway\n      client_secret_key: SECRET\n      token_endpoint_auth_method: private_key_jwt\n", "must be client_secret_basic or client_secret_post"},
	}
	for _, tc := range cases {
		_, err := ParseRoutesPayload([]byte(externalOriginRoute(tc.upstream, tc.oauth)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: expected an error with %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestUpstreamOAuthClientSecretKeyMustNotBeABearerKey(t *testing.T) {
	routes, err := ParseRoutesPayload([]byte(`
routes:
  - id: secrets-manager
    path_prefix: /secrets
    upstream: http://dienst-backend:8080
    upstream_oauth:
      enabled: true
      client_id: gateway
      client_secret_key: OTHER_ROUTE
  - id: other-route
    path_prefix: /other
    upstream: http://other:8080
`))
	if err != nil {
		t.Fatalf("parse routes: %v", err)
	}
	if err := ValidateRouteSecretKeys(routes); err == nil || !strings.Contains(err.Error(), "client_secret_key") {
		t.Fatalf("a client secret under another route's bearer key must be refused, got %v", err)
	}
	routes[0].UpstreamOAuth.ClientSecretKey = "SECRETS_MANAGER_OAUTH_CLIENT_SECRET"
	if err := ValidateRouteSecretKeys(routes); err != nil {
		t.Fatalf("distinct keys were refused: %v", err)
	}
	// Its own derived bearer key is refused too.
	routes[0].UpstreamOAuth.ClientSecretKey = "SECRETS_MANAGER"
	if err := ValidateRouteSecretKeys(routes); err == nil {
		t.Fatalf("a client secret under the route's own bearer key must be refused")
	}
	// Two routes may use the same client at the same service.
	routes[0].UpstreamOAuth.ClientSecretKey = "SHARED_OAUTH_CLIENT_SECRET"
	routes[1].UpstreamOAuth = &RouteUpstreamOAuth{Enabled: true, ClientID: "gateway", ClientSecretKey: "SHARED_OAUTH_CLIENT_SECRET"}
	if err := ValidateRouteSecretKeys(routes); err != nil {
		t.Fatalf("two routes sharing one client secret key were refused: %v", err)
	}
}
