package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

// accountRoutesPath lists the routes the caller may use, private ones
// included. Unlike the public catalog it requires a login. It lives below
// /account, which is reserved, so it cannot collide with a route's prefix.
const accountRoutesPath = "/account/routes"

type accountRoutesResponse struct {
	Service       string              `json:"service"`
	PublicBaseURL string              `json:"public_base_url"`
	ETag          string              `json:"etag"`
	Routes        []accountRouteEntry `json:"routes"`
}

type accountRouteEntry struct {
	ID                           string                     `json:"id"`
	DisplayName                  string                     `json:"display_name"`
	Description                  string                     `json:"description,omitempty"`
	PathPrefix                   string                     `json:"path_prefix"`
	Visibility                   string                     `json:"visibility"`
	MCPURL                       string                     `json:"mcp_url"`
	OpenAPISpecURL               string                     `json:"openapi_spec_url"`
	RouteInfoURL                 string                     `json:"route_info_url"`
	ProtectedResourceMetadataURL string                     `json:"protected_resource_metadata_url"`
	ScopesSupported              []string                   `json:"scopes_supported"`
	ResourceDocumentation        string                     `json:"resource_documentation,omitempty"`
	UpstreamOAuth                *accountRouteUpstreamOAuth `json:"upstream_oauth,omitempty"`
	Upstream                     string                     `json:"upstream,omitempty"`
	Health                       map[string]any             `json:"health"`
}

// accountRouteUpstreamOAuth tells a client that the route only works once
// the user connected an account at the upstream, and where to do that.
type accountRouteUpstreamOAuth struct {
	Connected  bool   `json:"connected"`
	ConnectURL string `json:"connect_url"`
	// ConnectLANOnly and ConnectHint are set for a route whose service
	// signs users in at an address that only exists in its own network.
	ConnectLANOnly bool   `json:"connect_lan_only,omitempty"`
	ConnectHint    string `json:"connect_hint,omitempty"`
}

func (s *Server) handleAccountRoutes(w http.ResponseWriter, r *http.Request) {
	if !allowsReadMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	// The answer depends on who asks; shared caches must never keep it.
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Add("Vary", "Authorization")
	w.Header().Add("Vary", "Cookie")

	routes := s.routesSnapshot()
	identity, credentialCovers, showUpstream, ok := s.authenticateAccountRoutes(r, routes)
	if !ok {
		// No resource_metadata: it would send OAuth clients after a token
		// for the gateway as a whole, which /authorize does not issue.
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-oauth-gateway"`)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "unauthorized",
			"error_description": "a valid bearer token or a browser session is required",
		})
		return
	}

	entries := make([]accountRouteEntry, 0, len(routes))
	for _, route := range routes {
		if !routeAccessAllowed(route, identity) || !credentialCovers(route) {
			continue
		}
		entries = append(entries, s.accountRouteEntry(route, identity, showUpstream))
	}

	etag := accountRoutesETag(entries)
	w.Header().Set("ETag", etag)
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, accountRoutesResponse{
		Service:       "mcp-oauth-gateway",
		PublicBaseURL: s.baseURL(r),
		ETag:          etag,
		Routes:        entries,
	})
}

// authenticateAccountRoutes identifies the caller of the route list. A
// request that carries an Authorization header is judged by that header
// alone: a bad token is an error, not a reason to fall back to a cookie.
//
// credentialCovers reports whether the credential itself may be used on a
// route. A browser session and a gateway-wide personal token cover every
// route; a token bound to one MCP resource covers only that route, so it
// does not learn which other routes its user may use. showUpstream is only
// set for an admin's browser session: tokens sit in other services'
// configuration and have no use for internal addresses.
func (s *Server) authenticateAccountRoutes(r *http.Request, routes []config.Route) (identity *auth.Identity, credentialCovers func(config.Route) bool, showUpstream bool, ok bool) {
	if strings.TrimSpace(r.Header.Get("Authorization")) == "" {
		identity, err := s.authManager.CurrentIdentity(r)
		if err != nil || identity == nil {
			return nil, nil, false, false
		}
		return identity, func(config.Route) bool { return true }, identity.IsAdmin, true
	}

	token, err := bearerToken(r.Header.Get("Authorization"))
	if err != nil {
		return nil, nil, false, false
	}
	// Ask the token validation the proxy uses, route by route, so both
	// always agree on where a token is good.
	covered := make(map[string]bool, len(routes))
	for _, route := range routes {
		validated, err := s.authManager.ValidateAccessToken(token, s.absoluteURL(route.PublicMCPPath()))
		if err != nil {
			continue
		}
		covered[route.ID] = true
		identity = validated
	}
	if identity == nil {
		// A gateway-wide token stays valid where it opens no route, e.g.
		// because none is configured; its list is then empty.
		identity, err = s.authManager.ValidateAccessToken(token, s.cfg.PublicBaseURL)
		if err != nil {
			return nil, nil, false, false
		}
	}
	return identity, func(route config.Route) bool { return covered[route.ID] }, false, true
}

func (s *Server) accountRouteEntry(route config.Route, identity *auth.Identity, showUpstream bool) accountRouteEntry {
	visibility := "public"
	if route.Access.IsPrivate() {
		visibility = "private"
	}
	entry := accountRouteEntry{
		ID:                           route.ID,
		DisplayName:                  route.DisplayName,
		Description:                  strings.TrimSpace(route.Notes),
		PathPrefix:                   route.NormalizedPathPrefix,
		Visibility:                   visibility,
		MCPURL:                       s.absoluteURL(route.PublicMCPPath()),
		OpenAPISpecURL:               s.absoluteURL(route.PublicOpenAPISpecPath()),
		RouteInfoURL:                 s.absoluteURL(route.PublicInfoPath()),
		ProtectedResourceMetadataURL: s.absoluteURL(route.ProtectedResourceMetadataPath()),
		ScopesSupported:              route.ScopeList(),
		ResourceDocumentation:        strings.TrimSpace(route.ResourceDocumentation),
		Health:                       healthJSON(s.health.get(route.ID)),
	}
	if entry.ScopesSupported == nil {
		entry.ScopesSupported = []string{}
	}
	if route.UsesUpstreamOAuth() {
		entry.UpstreamOAuth = &accountRouteUpstreamOAuth{
			Connected:  s.upstreamOAuth.connected(route, identity),
			ConnectURL: s.upstreamOAuthConnectURL(route),
		}
		if route.UpstreamOAuthExternalOrigin() != "" {
			entry.UpstreamOAuth.ConnectLANOnly = true
			entry.UpstreamOAuth.ConnectHint = upstreamOAuthLANOnlyHintEN
		}
	}
	if showUpstream {
		entry.Upstream = route.Upstream
	}
	return entry
}

// accountRoutesETag is a weak validator over the list. The time and latency
// of the last health check are left out: they change with every check and
// would defeat the point of asking cheaply whether anything changed.
func accountRoutesETag(entries []accountRouteEntry) string {
	stable := make([]accountRouteEntry, len(entries))
	for i, entry := range entries {
		health := make(map[string]any, len(entry.Health))
		for key, value := range entry.Health {
			if key == "checked_at" || key == "latency_ms" {
				continue
			}
			health[key] = value
		}
		entry.Health = health
		stable[i] = entry
	}
	raw, err := json.Marshal(stable)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return `W/"` + hex.EncodeToString(sum[:16]) + `"`
}

// etagMatches implements the weak comparison of If-None-Match (RFC 9110,
// section 13.1.2).
func etagMatches(header, etag string) bool {
	if etag == "" {
		return false
	}
	opaque := strings.TrimPrefix(etag, "W/")
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == opaque {
			return true
		}
	}
	return false
}
