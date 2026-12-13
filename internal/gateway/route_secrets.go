package gateway

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

// Where a route's upstream bearer comes from.
const (
	bearerSourceNone    = ""        // the route sends no upstream bearer
	bearerSourceUser    = "user"    // the user's own bearer from the auth store
	bearerSourceFile    = "file"    // the route secrets file
	bearerSourceStore   = "store"   // the route's bearer from the auth store
	bearerSourceMissing = "missing" // strict mode: expected in the file, not there
	bearerSourceClient  = "client"  // the caller's OAuth client entry of the file (client_upstream_bearer_keys)
)

// resolveUpstreamBearer picks the bearer the gateway sends to a route's
// upstream. Order: the caller's OAuth client entry of the route secrets
// file (client_upstream_bearer_keys), the user's own bearer, the route
// secrets file, the route's bearer in the auth store.
//
// A route with client rules forwards a caller only with the bearer of its
// matching rule: no match, or the entry missing from the file, gives
// bearerSourceMissing in every mode. Falling back to a shared bearer could
// hand one agent another agent's upstream account.
//
// In strict mode the auth store's route bearer is never sent. A route that
// still has one stored, or that names its key with upstream_bearer_key, is
// then expected to be in the file; if it is not, the source is
// bearerSourceMissing and the request must not be forwarded. Routes that
// never had an upstream bearer are not affected by strict mode.
func (s *Server) resolveUpstreamBearer(route config.Route, identity *auth.Identity) (token, source string) {
	if identity != nil && len(route.ClientUpstreamBearerKeys) > 0 {
		return s.resolveClientUpstreamBearer(route, identity)
	}
	if token, ok := s.authManager.RouteUserUpstreamBearer(route.ID, identity); ok {
		return token, bearerSourceUser
	}
	if s.routeSecrets == nil {
		if token, ok := s.authManager.RouteGlobalUpstreamBearer(route.ID); ok {
			return token, bearerSourceStore
		}
		return "", bearerSourceNone
	}
	if token, ok := s.routeSecrets.Lookup(route.UpstreamBearerSecretKey()); ok {
		return token, bearerSourceFile
	}
	stored, hasStored := s.authManager.RouteGlobalUpstreamBearer(route.ID)
	if !s.cfg.RouteSecrets.Strict {
		if hasStored {
			return stored, bearerSourceStore
		}
		return "", bearerSourceNone
	}
	if hasStored || route.UpstreamBearerKey != "" {
		return "", bearerSourceMissing
	}
	return "", bearerSourceNone
}

// routeBearerSource is resolveUpstreamBearer for a request without a user,
// which is what the admin pages and the health check describe.
func (s *Server) routeBearerSource(route config.Route) string {
	_, source := s.resolveUpstreamBearer(route, nil)
	return source
}

// routeBearerAvailable reports whether the route has a bearer that does not
// depend on the user.
func (s *Server) routeBearerAvailable(route config.Route) bool {
	source := s.routeBearerSource(route)
	return source == bearerSourceFile || source == bearerSourceStore
}

// routeBearerSourceLabel describes the source for the admin pages. It never
// contains the value.
func (s *Server) routeBearerSourceLabel(route config.Route) string {
	switch s.routeBearerSource(route) {
	case bearerSourceFile:
		label := fmt.Sprintf("aus der Secrets-Datei (%s", route.UpstreamBearerSecretKey())
		if loadedAt := s.routeSecrets.LoadedAt(); !loadedAt.IsZero() {
			label += ", Datei geladen " + loadedAt.Format("2006-01-02 15:04:05")
		}
		return label + ")"
	case bearerSourceStore:
		if s.routeSecrets != nil {
			return fmt.Sprintf("aus dem Admin-Formular; in der Secrets-Datei fehlt %s", route.UpstreamBearerSecretKey())
		}
		return "aus dem Admin-Formular"
	case bearerSourceMissing:
		return fmt.Sprintf("fehlt: %s steht nicht in der Secrets-Datei, die Route wird nicht weitergeleitet", route.UpstreamBearerSecretKey())
	}
	return "nicht gesetzt"
}

// upstreamBearerMissingBody answers a request the gateway does not forward
// because strict mode found no bearer for the route.
const upstreamBearerMissingBody = `{"error":"upstream_bearer_missing","error_description":"the gateway has no upstream credential configured for this route"}` + "\n"

func writeUpstreamBearerMissing(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Retry-After", "30")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(upstreamBearerMissingBody))
}

// missingBearerLog limits the log line about a missing bearer to one per
// route and minute.
func (s *Server) logMissingBearer(route config.Route) {
	now := time.Now()
	s.missingBearerMu.Lock()
	defer s.missingBearerMu.Unlock()
	if last, ok := s.missingBearerLogged[route.ID]; ok && now.Sub(last) < time.Minute {
		return
	}
	if s.missingBearerLogged == nil {
		s.missingBearerLogged = map[string]time.Time{}
	}
	s.missingBearerLogged[route.ID] = now
	log.Printf("gateway does not forward route=%s: key %s is not in the route secrets file (strict mode)", route.ID, route.UpstreamBearerSecretKey())
}

// routeSecretsHint says where the upstream bearer of a route is maintained:
// the configured hint with the route's id and key filled in, or the key in
// the secrets file if no hint is configured. For a route that has no id yet
// the placeholders stay readable.
func (s *Server) routeSecretsHint(routeID, explicitKey string) string {
	if s.routeSecrets == nil {
		return ""
	}
	routeID = strings.TrimSpace(routeID)
	key := "<ROUTE_ID>"
	if routeID != "" || strings.TrimSpace(explicitKey) != "" {
		key = config.Route{ID: routeID, UpstreamBearerKey: explicitKey}.UpstreamBearerSecretKey()
	}
	if routeID == "" {
		routeID = "<route-id>"
	}
	hint := s.cfg.RouteSecrets.Hint
	if hint == "" {
		return fmt.Sprintf("%s in %s", key, s.routeSecrets.Path())
	}
	return strings.NewReplacer("{route_id}", routeID, "{key}", key).Replace(hint)
}

func (s *Server) resolveClientUpstreamBearer(route config.Route, identity *auth.Identity) (string, string) {
	info, known := s.authManager.OAuthClientInfo(identity.ClientID)
	if !known {
		s.logClientWithoutBearer(route, "", nil, "no OAuth client")
		return "", bearerSourceMissing
	}
	key, _, matched := route.ClientUpstreamBearerSecretKey(info.Name, info.RedirectURIs)
	if !matched {
		s.logClientWithoutBearer(route, info.Name, info.RedirectURIs, "no client_upstream_bearer_keys rule matches")
		return "", bearerSourceMissing
	}
	if token, ok := s.routeSecrets.Lookup(key); ok {
		return token, bearerSourceClient
	}
	s.logClientWithoutBearer(route, info.Name, info.RedirectURIs, "key "+key+" is not in the route secrets file")
	return "", bearerSourceMissing
}

// logClientWithoutBearer says, at most once per route, client and minute,
// why a caller was not forwarded: the client name and redirect hosts are
// what an admin needs to add a rule. No secret values are logged.
func (s *Server) logClientWithoutBearer(route config.Route, clientName string, redirectURIs []string, reason string) {
	hosts := make([]string, 0, len(redirectURIs))
	for _, raw := range redirectURIs {
		if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
			hosts = append(hosts, parsed.Scheme+"://"+parsed.Host)
		}
	}
	logKey := route.ID + "\x00client\x00" + clientName + "\x00" + strings.Join(hosts, ",")
	now := time.Now()
	s.missingBearerMu.Lock()
	defer s.missingBearerMu.Unlock()
	if last, ok := s.missingBearerLogged[logKey]; ok && now.Sub(last) < time.Minute {
		return
	}
	if s.missingBearerLogged == nil {
		s.missingBearerLogged = map[string]time.Time{}
	}
	s.missingBearerLogged[logKey] = now
	log.Printf("gateway does not forward route=%s client_name=%q redirect_hosts=%q: %s", route.ID, clientName, strings.Join(hosts, ","), reason)
}
