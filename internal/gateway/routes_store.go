package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

type routeRuntime struct {
	Route   config.Route
	Handler http.Handler
	Close   func() error
	// Revalidate closes sessions whose agent lost access, if the transport
	// keeps sessions of its own.
	Revalidate func()
	// fingerprint identifies everything the handler was built from; a route
	// change that keeps it keeps the runtime and its running sessions.
	fingerprint string
}

func (s *Server) replaceRoutes(routes []config.Route) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.installRoutesLocked(cloneRoutes(routes), nil, false)
}

// restartRoute rebuilds one route's runtime even if its configuration is
// unchanged, e.g. after its executable was replaced. Its sessions end.
func (s *Server) restartRoute(routeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.runtime[routeID]; !ok {
		return fmt.Errorf("route not found")
	}
	return s.installRoutesLocked(cloneRoutes(s.routes), map[string]bool{routeID: true}, false)
}

func (s *Server) routesSnapshot() []config.Route {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneRoutes(s.routes)
}

func (s *Server) routeByID(routeID string) (config.Route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		if route.ID == routeID {
			return route, true
		}
	}
	return config.Route{}, false
}

func (s *Server) routeByProxyPath(requestPath string) (config.Route, http.Handler, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		if matchesExactOrChildPath(requestPath, route.PublicMCPPath()) {
			runtime, ok := s.runtime[route.ID]
			if !ok {
				return config.Route{}, nil, false
			}
			return runtime.Route, runtime.Handler, true
		}
	}
	return config.Route{}, nil, false
}

func (s *Server) routeByInfoPath(requestPath string) (config.Route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		if requestPath == route.PublicInfoPath() {
			return route, true
		}
	}
	return config.Route{}, false
}

func (s *Server) routeByDocsPath(requestPath string) (config.Route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		if requestPath == route.PublicDocsPath() {
			return route, true
		}
	}
	return config.Route{}, false
}

func (s *Server) routeByOpenAPISpecPath(requestPath string) (config.Route, http.Handler, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		specPath := route.PublicOpenAPISpecPath()
		// Open WebUI treats the configured OpenAPI URL as a base and appends
		// /openapi.json during connection checks. Accept both forms so users can
		// paste either the route base URL or the generated spec URL.
		if requestPath == specPath || requestPath == joinURLPath(specPath, "openapi.json") {
			runtime, ok := s.runtime[route.ID]
			if !ok {
				return config.Route{}, nil, false
			}
			return runtime.Route, runtime.Handler, true
		}
	}
	return config.Route{}, nil, false
}

func (s *Server) routeByOpenAPIToolPath(requestPath string) (config.Route, http.Handler, string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		prefix := route.PublicOpenAPIToolPathPrefix()
		if !matchesExactOrChildPath(requestPath, prefix) || requestPath == prefix {
			continue
		}
		runtime, ok := s.runtime[route.ID]
		if !ok {
			return config.Route{}, nil, "", false
		}
		operationID := strings.TrimPrefix(requestPath, prefix+"/")
		if operationID == "" || strings.Contains(operationID, "/") {
			return config.Route{}, nil, "", false
		}
		return runtime.Route, runtime.Handler, operationID, true
	}
	return config.Route{}, nil, "", false
}

func (s *Server) routeByProtectedMetadataPath(requestPath string) (config.Route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		if requestPath == route.ProtectedResourceMetadataPath() {
			return route, true
		}
	}
	return config.Route{}, false
}

func (s *Server) upsertRoute(originalID string, route config.Route) error {
	if err := config.NormalizeRoute(&route); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	nextRoutes := cloneRoutes(s.routes)
	replaced := false
	for i := range nextRoutes {
		if nextRoutes[i].ID == originalID && originalID != "" {
			nextRoutes[i] = route
			replaced = true
			break
		}
	}
	if !replaced {
		nextRoutes = append(nextRoutes, route)
	}

	return s.persistRoutesLocked(nextRoutes)
}

func (s *Server) validateUpsertRoute(originalID string, route config.Route) error {
	if err := config.NormalizeRoute(&route); err != nil {
		return err
	}

	s.mu.RLock()
	nextRoutes := cloneRoutes(s.routes)
	s.mu.RUnlock()

	replaced := false
	for i := range nextRoutes {
		if nextRoutes[i].ID == originalID && originalID != "" {
			nextRoutes[i] = route
			replaced = true
			break
		}
	}
	if !replaced {
		nextRoutes = append(nextRoutes, route)
	}
	if err := config.ValidateRoutes(nextRoutes); err != nil {
		return err
	}
	// Build the runtimes only to validate them; close them again so probe
	// STDIO bridges do not keep their sweep loops running.
	runtimes, err := s.buildRouteRuntime(nextRoutes)
	if err != nil {
		return err
	}
	closeRouteRuntimes(runtimes)
	return nil
}

func (s *Server) deleteRoute(routeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	nextRoutes := make([]config.Route, 0, len(s.routes))
	found := false
	for _, route := range s.routes {
		if route.ID == routeID {
			found = true
			continue
		}
		nextRoutes = append(nextRoutes, route)
	}
	if !found {
		return fmt.Errorf("route not found")
	}

	return s.persistRoutesLocked(nextRoutes)
}

func (s *Server) replacePersistedRoutes(routes []config.Route) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistRoutesLocked(routes)
}

func (s *Server) persistRoutesLocked(routes []config.Route) error {
	cloned := cloneRoutes(routes)
	if err := config.ValidateRoutes(cloned); err != nil {
		return err
	}
	// Credentials in forward headers go to the encrypted auth store; the
	// routes file only keeps a marker.
	seal, err := s.sealForwardHeaderSecrets(cloned)
	if err != nil {
		return err
	}
	if err := s.installRoutesLocked(cloned, nil, true); err != nil {
		// The old routes stay active and need their stored values.
		seal.rollback()
		return err
	}
	seal.commit()
	return nil
}

// installRoutesLocked swaps in routes. Routes whose runtime fingerprint is
// unchanged keep their runtime, so editing e.g. one route's access rules or
// display name does not restart every STDIO process; only new, changed,
// removed or force-restarted routes are rebuilt or closed.
func (s *Server) installRoutesLocked(routes []config.Route, forceRestart map[string]bool, persist bool) error {
	if s.routeSecrets != nil {
		if err := config.ValidateRouteSecretKeys(routes); err != nil {
			return err
		}
	}
	runtimes, built, err := s.buildRouteRuntimeReusing(routes, s.runtime, forceRestart)
	if err != nil {
		return err
	}
	if persist {
		if err := config.SaveRoutesFile(s.cfg.RoutesPath, routes); err != nil {
			closeRouteRuntimes(built)
			return err
		}
	}

	stale := make(map[string]routeRuntime)
	for id, old := range s.runtime {
		if current, ok := runtimes[id]; !ok || current.Handler != old.Handler {
			stale[id] = old
		}
	}
	s.routes = routes
	s.runtime = runtimes
	s.cfg.Routes = cloneRoutes(routes)
	closeRouteRuntimes(stale)
	staleIDs := make([]string, 0, len(stale))
	for id := range stale {
		staleIDs = append(staleIDs, id)
	}
	s.mcpSessions.closeRoutes(staleIDs)
	// Kept runtimes may have new access rules; close sessions that lost
	// access. Runs after the caller releases the routes lock.
	go s.revalidateSessions()
	return nil
}

func (s *Server) buildRouteRuntime(routes []config.Route) (map[string]routeRuntime, error) {
	runtimes, _, err := s.buildRouteRuntimeReusing(routes, nil, nil)
	return runtimes, err
}

// buildRouteRuntimeReusing returns runtimes for routes, reusing those in
// previous whose fingerprint is unchanged unless forced. built holds only
// the newly built runtimes, the ones a caller must close if it discards the
// result.
func (s *Server) buildRouteRuntimeReusing(routes []config.Route, previous map[string]routeRuntime, forceRestart map[string]bool) (runtimes, built map[string]routeRuntime, err error) {
	runtimes = make(map[string]routeRuntime, len(routes))
	built = make(map[string]routeRuntime, len(routes))
	for _, route := range cloneRoutes(routes) {
		fingerprint := s.routeRuntimeFingerprint(route)
		if prev, ok := previous[route.ID]; ok && !forceRestart[route.ID] && prev.fingerprint == fingerprint {
			prev.Route = route
			runtimes[route.ID] = prev
			continue
		}
		var (
			handler    http.Handler
			closeFn    func() error
			revalidate func()
			err        error
		)
		switch route.Transport {
		case "stdio":
			routeID := route.ID
			var bridge *stdioBridge
			bridge, err = newStdioBridgeWithOptions(route, s.resolveStdioSecrets, stdioBridgeOptions{
				IdleTimeout: s.cfg.StdioSessions.IdleTimeout,
				MaxPerAgent: s.cfg.StdioSessions.MaxSessionsPerUser,
				MaxPerRoute: s.cfg.StdioSessions.MaxSessionsRoute,
				Authorize: func(identity *auth.Identity) bool {
					return s.sessionStillAuthorized(routeID, identity)
				},
			})
			if bridge != nil {
				handler, closeFn, revalidate = bridge, bridge.Close, bridge.sweep
			}
		case "openapi":
			routeID := route.ID
			handler, err = newOpenAPIBridge(route, func(name, template string) string {
				return s.forwardHeaderTemplate(routeID, name, template)
			})
		default:
			handler, err = s.newReverseProxy(route)
		}
		if err != nil {
			closeRouteRuntimes(built)
			return nil, nil, err
		}
		runtime := routeRuntime{
			Route:       route,
			Handler:     newSessionBinding(route.ID, s.authManager.DeriveKey(sessionBindingKeyLabel), handler),
			Close:       closeFn,
			Revalidate:  revalidate,
			fingerprint: fingerprint,
		}
		runtimes[route.ID] = runtime
		built[route.ID] = runtime
	}
	return runtimes, built, nil
}

// routeRuntimeFingerprint covers every route setting a handler is built
// from. Settings that are read per request from the current route (access
// rules, scopes, OpenAPI session mode) or that are pure metadata are left
// out, so changing them keeps running sessions. New Route fields are
// included by default, which errs on the side of restarting.
func (s *Server) routeRuntimeFingerprint(route config.Route) string {
	route.DisplayName = ""
	route.ResourceDocumentation = ""
	route.Notes = ""
	route.Access = config.RouteAccess{}
	route.Deployment = nil
	route.UpstreamEnvironment = nil
	route.ScopesSupported = nil
	route.OpenAPISessionMode = ""
	raw, err := json.Marshal(route)
	if err != nil {
		// Never reuse a runtime whose configuration cannot be compared.
		return "unhashable:" + err.Error()
	}
	sum := sha256.New()
	sum.Write(raw)
	// STDIO processes read their secrets only at start: a changed secret
	// value must restart the route.
	if route.Stdio != nil && len(route.Stdio.EnvSecretRefs) != 0 {
		secrets, err := s.resolveStdioSecrets(route)
		if err != nil {
			sum.Write([]byte("secret-error:" + err.Error()))
		} else {
			names := make([]string, 0, len(secrets))
			for name := range secrets {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				sum.Write([]byte{0})
				sum.Write([]byte(name))
				sum.Write([]byte{0})
				sum.Write([]byte(secrets[name]))
			}
		}
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// sessionStillAuthorized reports whether the agent behind identity may still
// use the route: the user and credential still exist and the route's
// current access rules still admit the user.
func (s *Server) sessionStillAuthorized(routeID string, identity *auth.Identity) bool {
	fresh, ok := s.authManager.RevalidateIdentity(identity)
	if !ok {
		return false
	}
	route, ok := s.routeByID(routeID)
	if !ok {
		return false
	}
	return routeAccessAllowed(route, fresh)
}

// revalidateSessions closes sessions whose agent lost access. It runs after
// user, group or credential changes.
func (s *Server) revalidateSessions() {
	s.mu.RLock()
	revalidators := make([]func(), 0, len(s.runtime))
	for _, runtime := range s.runtime {
		if runtime.Revalidate != nil {
			revalidators = append(revalidators, runtime.Revalidate)
		}
	}
	s.mu.RUnlock()
	for _, revalidate := range revalidators {
		revalidate()
	}
}

func (s *Server) resolveStdioSecrets(route config.Route) (map[string]string, error) {
	if route.Stdio == nil || len(route.Stdio.EnvSecretRefs) == 0 {
		return nil, nil
	}
	return s.authManager.ResolveRouteEnvSecretRefs(route.ID, route.Stdio.EnvSecretRefs)
}

func closeRouteRuntimes(runtimes map[string]routeRuntime) {
	for _, runtime := range runtimes {
		if runtime.Close != nil {
			_ = runtime.Close()
		}
	}
}

func cloneRoutes(routes []config.Route) []config.Route {
	if len(routes) == 0 {
		return []config.Route{}
	}

	cloned := make([]config.Route, len(routes))
	for i := range routes {
		cloned[i] = routes[i]
		if routes[i].ScopesSupported != nil {
			cloned[i].ScopesSupported = append([]string(nil), routes[i].ScopesSupported...)
		}
		if routes[i].ForwardHeaders != nil {
			cloned[i].ForwardHeaders = make(map[string]string, len(routes[i].ForwardHeaders))
			for key, value := range routes[i].ForwardHeaders {
				cloned[i].ForwardHeaders[key] = value
			}
		}
		if routes[i].UpstreamEnvironment != nil {
			cloned[i].UpstreamEnvironment = make(map[string]string, len(routes[i].UpstreamEnvironment))
			for key, value := range routes[i].UpstreamEnvironment {
				cloned[i].UpstreamEnvironment[key] = value
			}
		}
		cloned[i].Access = config.RouteAccess{
			Visibility:    routes[i].Access.Visibility,
			Mode:          routes[i].Access.Mode,
			AllowedUsers:  append([]string(nil), routes[i].Access.AllowedUsers...),
			AllowedGroups: append([]string(nil), routes[i].Access.AllowedGroups...),
			DeniedUsers:   append([]string(nil), routes[i].Access.DeniedUsers...),
			DeniedGroups:  append([]string(nil), routes[i].Access.DeniedGroups...),
		}
		if routes[i].UpstreamOAuth != nil {
			oauth := *routes[i].UpstreamOAuth
			cloned[i].UpstreamOAuth = &oauth
		}
		if routes[i].Deployment != nil {
			cloned[i].Deployment = &config.RouteDeployment{
				Type:          routes[i].Deployment.Type,
				Managed:       routes[i].Deployment.Managed,
				Image:         routes[i].Deployment.Image,
				ContainerName: routes[i].Deployment.ContainerName,
				InternalPort:  routes[i].Deployment.InternalPort,
				Networks:      append([]string(nil), routes[i].Deployment.Networks...),
				RestartPolicy: routes[i].Deployment.RestartPolicy,
			}
		}
		if routes[i].Stdio != nil {
			cloned[i].Stdio = &config.RouteStdio{
				Command:       routes[i].Stdio.Command,
				Args:          append([]string(nil), routes[i].Stdio.Args...),
				EnvSecretRefs: cloneStringMap(routes[i].Stdio.EnvSecretRefs),
				WorkingDir:    routes[i].Stdio.WorkingDir,
			}
			if routes[i].Stdio.Env != nil {
				cloned[i].Stdio.Env = make(map[string]string, len(routes[i].Stdio.Env))
				for key, value := range routes[i].Stdio.Env {
					cloned[i].Stdio.Env[key] = value
				}
			}
		}
		if routes[i].OpenAPI != nil {
			cloned[i].OpenAPI = &config.RouteOpenAPI{
				SpecPath:       routes[i].OpenAPI.SpecPath,
				SpecURL:        routes[i].OpenAPI.SpecURL,
				BaseURL:        routes[i].OpenAPI.BaseURL,
				Headers:        cloneStringMap(routes[i].OpenAPI.Headers),
				TimeoutSeconds: routes[i].OpenAPI.TimeoutSeconds,
			}
		}
	}
	return cloned
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
