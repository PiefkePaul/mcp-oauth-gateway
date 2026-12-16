package auth

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// UpstreamOAuthClient is the gateway's client registration at the
// authorization server of a route's upstream. It is stored in the encrypted
// auth store next to the route's other secrets.
type UpstreamOAuthClient struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	// AuthMethod is how the client authenticates at the token endpoint:
	// "none", "client_secret_post" or "client_secret_basic".
	AuthMethod   string `json:"auth_method,omitempty"`
	RedirectURI  string `json:"redirect_uri"`
	RegisteredAt int64  `json:"registered_at"`
}

// UpstreamOAuthToken is one user's connection to a route's upstream.
type UpstreamOAuthToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	// Issuer and ClientID name the registration the tokens were issued to.
	// Tokens of another registration are useless and treated as absent.
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// Upstream is the MCP endpoint the tokens were obtained for. They are
	// never sent anywhere else, also not after the route was pointed at
	// another address.
	Upstream string `json:"upstream"`
	// ExternalOrigin is the route's upstream_oauth.external_origin at the
	// time of the authorization, empty for a route without one. Tokens of
	// another external origin belong to another issuer and resource.
	ExternalOrigin string `json:"external_origin,omitempty"`
	// ExpiresAt is the access token's expiry (Unix seconds), 0 if the
	// upstream did not say.
	ExpiresAt   int64 `json:"expires_at,omitempty"`
	ConnectedAt int64 `json:"connected_at"`
	RefreshedAt int64 `json:"refreshed_at,omitempty"`
	// Account is a label the upstream returned for the connected account,
	// e.g. a workspace name. Display only.
	Account string `json:"account,omitempty"`
}

// RouteUpstreamOAuthClient returns the stored client registration of a route.
func (m *Manager) RouteUpstreamOAuthClient(routeID string) (UpstreamOAuthClient, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[strings.TrimSpace(routeID)]
	if record == nil || record.UpstreamOAuthClient == nil {
		return UpstreamOAuthClient{}, false
	}
	return *record.UpstreamOAuthClient, true
}

// SetRouteUpstreamOAuthClient stores the client registration of a route.
// Tokens that were issued to another registration are dropped with it: the
// upstream would no longer accept or refresh them.
func (m *Manager) SetRouteUpstreamOAuthClient(routeID string, client UpstreamOAuthClient) error {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return fmt.Errorf("route id is required")
	}
	if strings.TrimSpace(client.ClientID) == "" || strings.TrimSpace(client.Issuer) == "" {
		return fmt.Errorf("upstream oauth client needs an issuer and a client id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.ensureRouteSecretLocked(routeID)
	record.UpstreamOAuthClient = &client
	for userID, token := range record.UserUpstreamOAuth {
		if token == nil || token.Issuer != client.Issuer || token.ClientID != client.ClientID {
			delete(record.UserUpstreamOAuth, userID)
		}
	}
	record.UpdatedAt = time.Now().Unix()
	return m.saveLocked()
}

// ClearRouteUpstreamOAuth removes a route's client registration and every
// user's connection, e.g. when upstream OAuth is switched off for the route.
func (m *Manager) ClearRouteUpstreamOAuth(routeID string) error {
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil || (record.UpstreamOAuthClient == nil && len(record.UserUpstreamOAuth) == 0) {
		return nil
	}
	record.UpstreamOAuthClient = nil
	record.UserUpstreamOAuth = nil
	record.UpdatedAt = time.Now().Unix()
	m.deleteEmptyRouteSecretLocked(routeID)
	return m.saveLocked()
}

// RouteUserUpstreamOAuth returns the user's connection to a route's upstream.
func (m *Manager) RouteUserUpstreamOAuth(routeID, userID string) (UpstreamOAuthToken, bool) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return UpstreamOAuthToken{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[strings.TrimSpace(routeID)]
	if record == nil {
		return UpstreamOAuthToken{}, false
	}
	token := record.UserUpstreamOAuth[userID]
	if token == nil || token.AccessToken == "" {
		return UpstreamOAuthToken{}, false
	}
	return *token, true
}

// SetRouteUserUpstreamOAuth stores the user's connection to a route's
// upstream. Access and refresh token are written in one step, as the
// upstream retires the old refresh token with every refresh.
func (m *Manager) SetRouteUserUpstreamOAuth(routeID, userID string, token UpstreamOAuthToken) error {
	routeID = strings.TrimSpace(routeID)
	userID = strings.TrimSpace(userID)
	if routeID == "" || userID == "" {
		return fmt.Errorf("route id and user id are required")
	}
	if token.AccessToken == "" {
		return fmt.Errorf("access token is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data.Users[userID]; !ok {
		return fmt.Errorf("user not found")
	}
	record := m.ensureRouteSecretLocked(routeID)
	if record.UserUpstreamOAuth == nil {
		record.UserUpstreamOAuth = map[string]*UpstreamOAuthToken{}
	}
	record.UserUpstreamOAuth[userID] = &token
	record.UpdatedAt = time.Now().Unix()
	return m.saveLocked()
}

// DeleteRouteUserUpstreamOAuth removes the user's connection to a route's
// upstream. Removing one that does not exist is not an error.
func (m *Manager) DeleteRouteUserUpstreamOAuth(routeID, userID string) error {
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		return nil
	}
	if _, ok := record.UserUpstreamOAuth[strings.TrimSpace(userID)]; !ok {
		return nil
	}
	delete(record.UserUpstreamOAuth, strings.TrimSpace(userID))
	record.UpdatedAt = time.Now().Unix()
	m.deleteEmptyRouteSecretLocked(routeID)
	return m.saveLocked()
}

// RouteUpstreamOAuthUserCount returns how many users are connected to a
// route's upstream.
func (m *Manager) RouteUpstreamOAuthUserCount(routeID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[strings.TrimSpace(routeID)]
	if record == nil {
		return 0
	}
	return len(record.UserUpstreamOAuth)
}

// SanitizeNext returns next if it is a path on this site a browser may be
// sent to after a form, and "" otherwise.
func SanitizeNext(next string) string {
	return sanitizeNext(next)
}

// RenderBrowserRedirect sends the browser to targetURL with a small page
// instead of a 3xx answer. The gateway's pages carry the CSP
// "form-action 'self'", and browsers apply that to redirects that follow a
// form post too, so a form cannot be answered with a redirect to another
// site.
func RenderBrowserRedirect(w http.ResponseWriter, title, targetURL string) {
	renderRedirectHTML(w, title, targetURL)
}
