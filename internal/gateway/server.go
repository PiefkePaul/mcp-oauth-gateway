package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/secretsfile"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/webui"
)

type Server struct {
	cfg            *config.Config
	authManager    *auth.Manager
	dockerManager  *dockerManager
	buildManager   *artifactBuilder
	stdioInstaller *stdioInstaller
	mu             sync.RWMutex
	routes         []config.Route
	runtime        map[string]routeRuntime
	mcpSessions    *mcpSessionPool
	health         *healthStore
	openIDUsage    openIDUsage

	// routeSecrets is the file an external agent writes the routes'
	// upstream bearers to; nil when none is configured.
	routeSecrets *secretsfile.Store
	// secretBroker takes upstream bearers from the admin form and writes
	// them into the secret manager; nil when none is configured.
	secretBroker        *secretBroker
	missingBearerMu     sync.Mutex
	missingBearerLogged map[string]time.Time

	// upstreamOAuth connects users to upstreams that are OAuth protected
	// themselves, see upstream_oauth.go.
	upstreamOAuth *upstreamOAuthManager
}

func New(cfg *config.Config, authManager *auth.Manager) (*Server, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if authManager == nil {
		return nil, fmt.Errorf("auth manager is required")
	}

	server := &Server{
		cfg:         cfg,
		authManager: authManager,
		runtime:     make(map[string]routeRuntime, len(cfg.Routes)),
		mcpSessions: newMCPSessionPool(),
		health:      newHealthStore(),
	}
	server.upstreamOAuth = newUpstreamOAuthManager(server)
	if cfg.RouteSecrets.File != "" {
		server.routeSecrets = secretsfile.Open(cfg.RouteSecrets.File)
	}
	server.secretBroker = newSecretBroker(cfg.SecretBroker)
	if cfg.DockerManagement.Enabled {
		dockerManager, err := newDockerManager(cfg.DockerManagement)
		if err != nil {
			return nil, err
		}
		server.dockerManager = dockerManager
	}
	server.buildManager = newArtifactBuilder(cfg.BuildManagement, server.dockerManager)
	server.stdioInstaller = newStdioInstaller(cfg.StdioInstaller)
	if err := server.replaceRoutes(cfg.Routes); err != nil {
		return nil, err
	}
	server.sealStoredForwardHeaders()
	authManager.SetResourceAccessChecker(server.authorizeResourceAccess)
	authManager.SetResourceLister(server.listAccessibleResources)
	authManager.SetChangeListener(server.revalidateSessions)
	authManager.SetAccountConnectionsLister(server.accountConnections)

	return server, nil
}

// authConfigFor translates the gateway configuration into the one of the
// auth manager.
func authConfigFor(cfg *config.Config) auth.Config {
	return auth.Config{
		StorePath:                  cfg.Auth.StorePath,
		MasterKey:                  cfg.Auth.MasterKey,
		AccessTokenTTL:             cfg.Auth.AccessTokenTTL,
		TrustedProxies:             cfg.Auth.TrustedProxies,
		ClientIPHeader:             cfg.Auth.ClientIPHeader,
		RefreshTokenTTL:            cfg.Auth.RefreshTokenTTL,
		RefreshTokenReuseGrace:     cfg.Auth.RefreshTokenReuseGrace,
		AuthorizationCodeTTL:       cfg.Auth.AuthorizationCodeTTL,
		SessionTTL:                 cfg.Auth.SessionTTL,
		AdminSessionTTL:            cfg.Auth.AdminSessionTTL,
		AdminReconfirmAfter:        cfg.Auth.AdminReconfirmAfter,
		PublicBaseURL:              cfg.PublicBaseURL,
		PortalTitle:                cfg.AccountPortalTitle,
		AllowSelfSignup:            cfg.AllowSelfSignup,
		BootstrapEmail:             cfg.BootstrapEmail,
		BootstrapPassword:          cfg.BootstrapPassword,
		AllowedEmails:              cfg.AllowedEmails,
		AllowedEmailDomains:        cfg.AllowedEmailDomains,
		AllowedRedirectOrigins:     cfg.Auth.AllowedRedirectOrigins,
		AllowUnboundTokens:         cfg.Auth.AllowUnboundTokens,
		RequireBoundPersonalTokens: !cfg.Auth.AllowUnboundPersonalTokens,
		LazyClientRegistration:     cfg.Auth.LazyClientRegistration,
		RequireSecondFactor:        cfg.Auth.RequireSecondFactor,
	}
}

func Run(cfg *config.Config) error {
	authManager, err := auth.NewManager(authConfigFor(cfg))
	if err != nil {
		return err
	}

	handler, err := New(cfg, authManager)
	if err != nil {
		return err
	}
	var httpHandler http.Handler = securityHeadersMiddleware(cfg.PublicBaseURL, handler)
	if cfg.AccessLog {
		httpHandler = accessLogMiddleware(httpHandler)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	log.Printf(
		"starting mcp-oauth-gateway listen=%s public_base_url=%s routes=%d",
		cfg.ListenAddr,
		cfg.PublicBaseURL,
		len(cfg.Routes),
	)

	if cfg.HealthCheck.Enabled {
		handler.startHealthChecks(cfg.HealthCheck.Interval)
	}
	if handler.routeSecrets != nil {
		log.Printf("route secrets file=%s reload=%s strict=%t", cfg.RouteSecrets.File, cfg.RouteSecrets.Reload, cfg.RouteSecrets.Strict)
		go handler.routeSecrets.Watch(context.Background(), cfg.RouteSecrets.Reload)
		go reloadOnHangup(handler.routeSecrets)
	}
	if handler.secretBroker != nil {
		log.Printf("secret broker url=%s: the admin form hands upstream bearers to the broker and stores none", cfg.SecretBroker.URL)
	}

	return httpServer.ListenAndServe()
}

// maxAccountRequestBytes bounds request bodies of the OAuth and account
// endpoints, which are reachable without authentication and only ever
// carry small forms or JSON documents.
const maxAccountRequestBytes = 1 << 20

func limitsRequestBody(requestPath string) bool {
	switch requestPath {
	case "/register", "/authorize", "/token", "/account":
		return true
	}
	return strings.HasPrefix(requestPath, "/account/") || strings.HasPrefix(requestPath, "/register/")
}

// securityHeadersMiddleware sets headers every response should carry. The
// HTML pages add their own Content-Security-Policy.
func securityHeadersMiddleware(publicBaseURL string, next http.Handler) http.Handler {
	hsts := strings.HasPrefix(strings.ToLower(strings.TrimSpace(publicBaseURL)), "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		if hsts {
			header.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && limitsRequestBody(r.URL.Path) {
		r.Body = http.MaxBytesReader(w, r.Body, maxAccountRequestBytes)
	}

	switch r.URL.Path {
	case "/":
		s.handleIndex(w, r)
		return
	case "/healthz":
		s.handleHealthz(w, r)
		return
	case "/docs":
		s.handleDocsIndex(w, r)
		return
	case "/.well-known/oauth-authorization-server":
		s.authManager.HandleAuthorizationServerMetadata(w, r)
		return
	case "/.well-known/oauth-protected-resource":
		s.handleGatewayProtectedResourceMetadata(w, r)
		return
	case "/.well-known/openid-configuration":
		s.openIDUsage.record(r)
		s.authManager.HandleOpenIDConfiguration(w, r)
		return
	case "/register":
		s.authManager.HandleClientRegistration(w, r)
		return
	case "/authorize":
		if s.interceptAuthorizeForUpstream(w, r) {
			return
		}
		s.authManager.HandleAuthorize(w, r)
		return
	case "/token":
		s.authManager.HandleToken(w, r)
		return
	case "/account":
		s.authManager.HandleAccount(w, r)
		return
	case "/account/password":
		s.authManager.HandleAccountPassword(w, r)
		return
	case "/account/devices/delete":
		s.authManager.HandleAccountDeviceDelete(w, r)
		return
	case "/account/tokens/create":
		s.authManager.HandleAccountTokenCreate(w, r)
		return
	case "/account/tokens/delete":
		s.authManager.HandleAccountTokenDelete(w, r)
		return
	case "/account/login":
		s.authManager.HandleAccountLogin(w, r)
		return
	case "/account/login/2fa":
		s.authManager.HandleAccountLoginSecondFactor(w, r)
		return
	case "/account/login/2fa/setup":
		s.authManager.HandleAccountLoginSecondFactorSetup(w, r)
		return
	case "/account/2fa":
		s.authManager.HandleAccountSecondFactor(w, r)
		return
	case "/account/confirm":
		s.authManager.HandleAccountConfirm(w, r)
		return
	case "/account/passkey.js":
		s.authManager.HandlePasskeyScript(w, r)
		return
	case "/account/login/2fa/passkey/begin":
		s.authManager.HandlePasskeyLoginBegin(w, r)
		return
	case "/account/login/2fa/passkey/finish":
		s.authManager.HandlePasskeyLoginFinish(w, r)
		return
	case "/account/login/2fa/setup/passkey/begin":
		s.authManager.HandlePasskeySetupBegin(w, r)
		return
	case "/account/login/2fa/setup/passkey/finish":
		s.authManager.HandlePasskeySetupFinish(w, r)
		return
	case "/account/2fa/passkey/register/begin":
		s.authManager.HandleAccountPasskeyRegisterBegin(w, r)
		return
	case "/account/2fa/passkey/register/finish":
		s.authManager.HandleAccountPasskeyRegisterFinish(w, r)
		return
	case "/account/2fa/passkey/confirm/begin":
		s.authManager.HandleAccountPasskeyConfirmBegin(w, r)
		return
	case "/account/2fa/passkey/confirm/finish":
		s.authManager.HandleAccountPasskeyConfirmFinish(w, r)
		return
	case "/account/2fa/passkey/delete":
		s.authManager.HandleAccountPasskeyDelete(w, r)
		return
	case "/account/2fa/confirm":
		s.authManager.HandleAccountSecondFactorConfirm(w, r)
		return
	case "/account/2fa/recovery":
		s.authManager.HandleAccountSecondFactorRecovery(w, r)
		return
	case "/account/2fa/disable":
		s.authManager.HandleAccountSecondFactorDisable(w, r)
		return
	case "/account/logout":
		s.authManager.HandleAccountLogout(w, r)
		return
	case "/account/register":
		s.authManager.HandleAccountRegister(w, r)
		return
	case accountRoutesPath:
		s.handleAccountRoutes(w, r)
		return
	case upstreamOAuthConnectionsPath:
		s.handleUpstreamConnections(w, r)
		return
	case upstreamOAuthConnectPath:
		s.handleUpstreamConnect(w, r)
		return
	case upstreamOAuthDisconnectPath:
		s.handleUpstreamDisconnect(w, r)
		return
	case upstreamOAuthCallbackPath:
		s.handleUpstreamCallback(w, r)
		return
	case "/admin":
		s.handleAdminDashboard(w, r)
		return
	case "/admin/routes/save":
		s.handleAdminRouteSave(w, r)
		return
	case "/admin/routes/check":
		s.handleAdminRouteCheck(w, r)
		return
	case "/admin/routes/check-all":
		s.handleAdminRouteCheckAll(w, r)
		return
	case "/admin/routes/restart":
		s.handleAdminRouteRestart(w, r)
		return
	case "/admin/routes/delete":
		s.handleAdminRouteDelete(w, r)
		return
	case "/admin/routes/export":
		s.handleAdminRoutesExport(w, r)
		return
	case "/admin/routes/import":
		s.handleAdminRoutesImport(w, r)
		return
	case "/admin/deployments/create":
		s.handleAdminDeploymentCreate(w, r)
		return
	case "/admin/deployments/start":
		s.handleAdminDeploymentStart(w, r)
		return
	case "/admin/deployments/stop":
		s.handleAdminDeploymentStop(w, r)
		return
	case "/admin/deployments/remove":
		s.handleAdminDeploymentRemove(w, r)
		return
	case "/admin/artifacts/build":
		s.handleAdminArtifactBuild(w, r)
		return
	case "/admin/stdio/install":
		s.handleAdminStdioInstall(w, r)
		return
	case "/admin/users/create":
		s.handleAdminUserCreate(w, r)
		return
	case "/admin/users/password":
		s.handleAdminUserPassword(w, r)
		return
	case "/admin/users/2fa/reset":
		s.handleAdminUserSecondFactorReset(w, r)
		return
	case "/admin/users/delete":
		s.handleAdminUserDelete(w, r)
		return
	case "/admin/users/admin":
		s.handleAdminUserAdmin(w, r)
		return
	case "/admin/users/groups":
		s.handleAdminUserGroups(w, r)
		return
	case "/admin/users/devices/delete":
		s.handleAdminUserDeviceDelete(w, r)
		return
	case "/admin/users/tokens/delete":
		s.handleAdminUserTokenDelete(w, r)
		return
	case "/admin/groups/create":
		s.handleAdminGroupCreate(w, r)
		return
	case "/admin/groups/delete":
		s.handleAdminGroupDelete(w, r)
		return
	case "/admin/clients/delete":
		s.handleAdminClientDelete(w, r)
		return
	}

	if strings.HasPrefix(r.URL.Path, webui.FontsPath) {
		webui.ServeFont(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server/") {
		s.authManager.HandleAuthorizationServerMetadata(w, r)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/.well-known/openid-configuration/") {
		s.openIDUsage.record(r)
		s.authManager.HandleOpenIDConfiguration(w, r)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/register/") {
		s.authManager.HandleClientConfiguration(w, r)
		return
	}

	if route, ok := s.routeByProtectedMetadataPath(r.URL.Path); ok {
		s.handleProtectedResourceMetadata(w, r, route)
		return
	}

	if route, handler, ok := s.routeByProxyPath(r.URL.Path); ok {
		s.handleProxy(w, r, route, handler)
		return
	}

	if route, handler, ok := s.routeByOpenAPISpecPath(r.URL.Path); ok {
		s.handleRouteOpenAPISpec(w, r, route, handler)
		return
	}

	if route, handler, operationID, ok := s.routeByOpenAPIToolPath(r.URL.Path); ok {
		s.handleRouteOpenAPIToolCall(w, r, route, handler, operationID)
		return
	}

	if route, ok := s.routeByDocsPath(r.URL.Path); ok {
		s.handleRouteDocs(w, r, route)
		return
	}

	if route, ok := s.routeByInfoPath(r.URL.Path); ok {
		s.handleRouteInfo(w, r, route)
		return
	}

	http.NotFound(w, r)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if !allowsReadMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if !wantsJSON(r) {
		s.renderPublicDashboard(w, r)
		return
	}

	// Upstream addresses name internal hosts; only admins get to see them.
	showUpstream := s.requestIsAdmin(r)
	routesSnapshot := s.routesSnapshot()
	routes := make([]map[string]any, 0, len(routesSnapshot))
	for i := range routesSnapshot {
		route := routesSnapshot[i]
		if !routeVisibleInPublicCatalog(route) {
			continue
		}
		payload := map[string]any{
			"id":                              route.ID,
			"display_name":                    route.DisplayName,
			"route_info_url":                  s.absoluteURL(route.PublicInfoPath()),
			"mcp_url":                         s.absoluteURL(route.PublicMCPPath()),
			"openapi_spec_url":                s.absoluteURL(route.PublicOpenAPISpecPath()),
			"protected_resource_metadata_url": s.absoluteURL(route.ProtectedResourceMetadataPath()),
			"scopes_supported":                route.ScopeList(),
			"health":                          healthJSON(s.health.get(route.ID)),
		}
		if showUpstream {
			payload["upstream"] = route.Upstream
		}
		if strings.TrimSpace(route.ResourceDocumentation) != "" {
			payload["resource_documentation"] = route.ResourceDocumentation
		}
		routes = append(routes, payload)
	}

	payload := map[string]any{
		"service":                           "mcp-oauth-gateway",
		"public_base_url":                   s.baseURL(r),
		"authorization_server_metadata_url": s.absoluteURL("/.well-known/oauth-authorization-server"),
		"openid_configuration_url":          s.absoluteURL("/.well-known/openid-configuration"),
		"dynamic_client_registration_url":   s.absoluteURL("/register"),
		"authorization_endpoint":            s.absoluteURL("/authorize"),
		"token_endpoint":                    s.absoluteURL("/token"),
		"account_portal_url":                s.absoluteURL("/account"),
		"account_routes_url":                s.absoluteURL(accountRoutesPath),
		"admin_dashboard_url":               s.absoluteURL("/admin"),
		"self_signup_enabled":               s.cfg.AllowSelfSignup,
		"routes":                            routes,
	}
	// How the gateway was set up is nobody's business but the admins'.
	if showUpstream {
		payload["bootstrap_user_configured"] = s.cfg.BootstrapEmail != ""
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !allowsReadMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}

	// Public and unauthenticated: report liveness only, not how the gateway
	// is set up.
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"routes": len(s.routesSnapshot()),
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// requestIsAdmin reports whether the request carries an admin's browser
// session.
func (s *Server) requestIsAdmin(r *http.Request) bool {
	identity, err := s.authManager.CurrentIdentity(r)
	return err == nil && identity != nil && identity.IsAdmin
}

func (s *Server) handleRouteInfo(w http.ResponseWriter, r *http.Request, route config.Route) {
	if !allowsReadMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if route.Access.IsPrivate() {
		identity, err := s.authManager.CurrentIdentity(r)
		if err != nil {
			http.Redirect(w, r, "/account/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		if !routeAccessAllowed(route, identity) {
			http.Error(w, "route info access forbidden", http.StatusForbidden)
			return
		}
	}

	payload := map[string]any{
		"id":                              route.ID,
		"display_name":                    route.DisplayName,
		"path_prefix":                     route.NormalizedPathPrefix,
		"mcp_url":                         s.absoluteURL(route.PublicMCPPath()),
		"openapi_spec_url":                s.absoluteURL(route.PublicOpenAPISpecPath()),
		"protected_resource_metadata_url": s.absoluteURL(route.ProtectedResourceMetadataPath()),
		"authorization_server_url":        s.absoluteURL("/.well-known/oauth-authorization-server"),
		"account_portal_url":              s.absoluteURL("/account"),
		"scopes_supported":                route.ScopeList(),
		"health":                          healthJSON(s.health.get(route.ID)),
	}
	if s.requestIsAdmin(r) {
		payload["upstream"] = route.Upstream
	}
	if strings.TrimSpace(route.ResourceDocumentation) != "" {
		payload["resource_documentation"] = route.ResourceDocumentation
	}

	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request, route config.Route) {
	resourceURL := s.absoluteURL(route.PublicMCPPath())
	s.authManager.WriteProtectedResourceMetadata(
		w,
		r,
		resourceURL,
		route.ScopeList(),
		[]string{s.baseURL(r)},
		route.ResourceDocumentation,
	)
}

func (s *Server) handleGatewayProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	baseURL := s.baseURL(r)
	s.authManager.WriteProtectedResourceMetadata(
		w,
		r,
		baseURL,
		s.allSupportedScopes(),
		[]string{baseURL},
		"",
	)
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request, route config.Route, handler http.Handler) {
	// Checked before authentication, so the answer is the same for everyone
	// and nothing but the MCP path and its clean children reaches a handler.
	if !proxyPathAllowed(r.URL.Path, route.PublicMCPPath()) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_path",
			"error_description": "the request path is not a valid path below this MCP endpoint",
		})
		return
	}

	identity, ok := s.authenticateRouteBearer(w, r, route)
	if !ok {
		return
	}

	if handler == nil {
		http.Error(w, "route handler is unavailable", http.StatusInternalServerError)
		return
	}

	ctx := auth.WithIdentity(r.Context(), identity)
	handler.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) writeChallenge(w http.ResponseWriter, r *http.Request, route config.Route) {
	metadataURL := s.absoluteURL(route.ProtectedResourceMetadataPath())
	scope := strings.Join(route.ScopeList(), " ")

	w.Header().Set("WWW-Authenticate", s.authManager.ChallengeHeader(metadataURL, scope))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusUnauthorized, map[string]any{
		"error":             "unauthorized",
		"error_description": "a valid bearer token for this MCP resource is required",
	})
}

func (s *Server) absoluteURL(path string) string {
	return strings.TrimRight(s.cfg.PublicBaseURL, "/") + path
}

func (s *Server) baseURL(r *http.Request) string {
	if strings.TrimSpace(s.cfg.PublicBaseURL) != "" {
		return strings.TrimRight(s.cfg.PublicBaseURL, "/")
	}
	return strings.TrimRight(auth.BaseURLFromRequest(r), "/")
}

func (s *Server) allSupportedScopes() []string {
	seen := map[string]bool{}
	scopes := []string{}
	for _, route := range s.routesSnapshot() {
		for _, scope := range route.ScopeList() {
			scope = strings.TrimSpace(scope)
			if scope == "" || seen[scope] {
				continue
			}
			seen[scope] = true
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		return []string{"mcp"}
	}
	return scopes
}

func (s *Server) newReverseProxy(route config.Route) (http.Handler, error) {
	target, err := url.Parse(route.Upstream)
	if err != nil {
		return nil, fmt.Errorf("parse route %q upstream: %w", route.ID, err)
	}

	upstreamBasePath := joinURLPath(target.Path, route.NormalizedUpstreamPath)
	publicBasePath := route.PublicMCPPath()
	upstreamOAuth := route.UsesUpstreamOAuth()

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.URL.User = target.User
			pr.Out.Host = target.Host
			pr.Out.URL.Path = rewriteUpstreamPath(pr.In.URL.Path, publicBasePath, upstreamBasePath)
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = joinRawQuery(target.RawQuery, pr.In.URL.RawQuery)

			if upstreamOAuth {
				// Typically a service of someone else: it learns neither
				// who called the gateway from where nor the gateway's
				// cookies. (Rewrite already dropped Forwarded and the
				// X-Forwarded-* headers of the incoming request.)
				pr.Out.Header.Del("Cookie")
			} else {
				pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
				pr.SetXForwarded()
				if forwardedHost := strings.TrimSpace(pr.In.Header.Get("X-Forwarded-Host")); forwardedHost != "" {
					pr.Out.Header.Set("X-Forwarded-Host", forwardedHost)
				}
				if forwardedProto := strings.TrimSpace(pr.In.Header.Get("X-Forwarded-Proto")); forwardedProto != "" {
					pr.Out.Header.Set("X-Forwarded-Proto", forwardedProto)
				}
				pr.Out.Header.Set("X-Forwarded-Prefix", route.NormalizedPathPrefix)
			}

			if !route.PassAuthorization {
				pr.Out.Header.Del("Authorization")
			}

			identity := auth.IdentityFromContext(pr.In.Context())
			for headerName, templateValue := range route.HeaderTemplates() {
				templateValue = s.forwardHeaderTemplate(route.ID, headerName, templateValue)
				// Without an identity (health checks) only headers
				// that do not name the user are sent,
				// e.g. a static upstream API key.
				if identity == nil && headerTemplateNeedsIdentity(templateValue) {
					pr.Out.Header.Del(headerName)
					continue
				}
				value := expandHeaderTemplate(templateValue, route, identity)
				if strings.TrimSpace(value) == "" {
					pr.Out.Header.Del(headerName)
					continue
				}
				pr.Out.Header.Set(headerName, value)
			}
			if upstreamOAuth {
				// The user's own token for the upstream, looked up by the
				// handler below. Route bearers do not apply.
				pr.Out.Header.Del("Authorization")
				if token, _ := pr.In.Context().Value(upstreamAccessTokenKey{}).(string); token != "" {
					pr.Out.Header.Set("Authorization", "Bearer "+token)
				}
				return
			}
			if upstreamBearer, _ := s.resolveUpstreamBearer(route, identity); upstreamBearer != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+upstreamBearer)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			return s.rewriteUpstreamUnauthorized(route, resp)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("gateway proxy error route=%s path=%s err=%v", route.ID, r.URL.Path, err)
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":             "bad_gateway",
				"error_description": "the upstream MCP server could not be reached",
			})
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if upstreamOAuth {
			token, err := s.upstreamOAuth.accessToken(r.Context(), route, auth.IdentityFromContext(r.Context()))
			switch {
			case errors.Is(err, errUpstreamOAuthNotConnected):
				s.writeUpstreamAuthorizationRequired(w, route)
				return
			case err != nil:
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"error":             "upstream_token_unavailable",
					"error_description": "the gateway could not renew your access to the upstream service; try again shortly",
				})
				return
			}
			proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), upstreamAccessTokenKey{}, token)))
			return
		}
		// Strict mode: a route whose bearer should be in the route
		// secrets file but is not is answered here. Forwarding it without
		// a bearer, or with the old one from the auth store, would hide
		// that the file is incomplete.
		if _, source := s.resolveUpstreamBearer(route, auth.IdentityFromContext(r.Context())); source == bearerSourceMissing {
			s.logMissingBearer(route)
			writeUpstreamBearerMissing(w)
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

// upstreamUnauthorizedBody explains a 401 from the upstream. It is sent as
// 502 because the client's own credentials were accepted by the gateway.
const upstreamUnauthorizedBody = `{"error":"upstream_unauthorized","error_description":"the upstream MCP server rejected the credentials the gateway sent; check the route's Upstream Bearer (and that it has no surrounding quotes)"}` + "\n"

// rewriteUpstreamUnauthorized turns an upstream 401 into a 502. Passing the
// 401 through would look to the client as if its gateway token were invalid,
// sending OAuth clients into endless re-authorization loops, while the real
// problem is the credential the gateway uses for the upstream. Routes that
// pass the client's Authorization header through keep the upstream's 401.
func (s *Server) rewriteUpstreamUnauthorized(route config.Route, resp *http.Response) error {
	if resp.StatusCode != http.StatusUnauthorized || route.PassAuthorization {
		return nil
	}
	if route.UsesUpstreamOAuth() {
		// The user's token was refused: have the next request renew it.
		var identity *auth.Identity
		if resp.Request != nil {
			identity = auth.IdentityFromContext(resp.Request.Context())
		}
		s.upstreamOAuth.noteRejected(route, identity)
		log.Printf("gateway upstream rejected the user's oauth token route=%s status=401", route.ID)
		replaceUpstreamResponse(resp, http.StatusBadGateway, upstreamOAuthRejectedBody)
		return nil
	}
	_, userBearers := s.authManager.RouteUpstreamBearerConfigured(route.ID)
	log.Printf("gateway upstream rejected credentials route=%s status=401 upstream_bearer_source=%q user_upstream_bearers=%d", route.ID, s.routeBearerSource(route), len(userBearers))

	replaceUpstreamResponse(resp, http.StatusBadGateway, upstreamUnauthorizedBody)
	return nil
}

// upstreamOAuthRejectedBody explains a 401 the upstream gave to the user's
// own OAuth token.
const upstreamOAuthRejectedBody = `{"error":"upstream_unauthorized","error_description":"the upstream service rejected your access token; the gateway renews it on the next request, and if that keeps failing reconnect the service under /account/connections"}` + "\n"

// replaceUpstreamResponse swaps an upstream response for a JSON answer of
// the gateway's own.
func replaceUpstreamResponse(resp *http.Response, status int, body string) {
	_ = resp.Body.Close()
	resp.StatusCode = status
	resp.Status = fmt.Sprintf("%d %s", status, http.StatusText(status))
	resp.Header = http.Header{}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Body = io.NopCloser(strings.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.TransferEncoding = nil
	resp.Trailer = nil
}

// maxPathUnescapeRounds bounds how often a path segment is unescaped again
// when looking for dot segments an upstream might decode a second time.
const maxPathUnescapeRounds = 3

// proxyPathAllowed reports whether requestPath (already decoded once by
// net/http) is the route's public MCP path or a clean path below it. The
// upstream is reached with the gateway's own credentials, so a caller must
// not be able to steer the request to other paths on the upstream host with
// "..", empty segments, backslashes or encoded variants of them.
func proxyPathAllowed(requestPath, publicBasePath string) bool {
	if !matchesExactOrChildPath(requestPath, publicBasePath) {
		return false
	}
	for i := 0; i < len(requestPath); i++ {
		if c := requestPath[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return false
		}
	}
	// One trailing slash is harmless and some clients send it.
	trimmed := requestPath
	if len(trimmed) > 1 && strings.HasSuffix(trimmed, "/") {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	if path.Clean(trimmed) != trimmed {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(trimmed, publicBasePath), "/") {
		if !proxyPathSegmentAllowed(segment) {
			return false
		}
	}
	return true
}

// proxyPathSegmentAllowed rejects segments that are dot segments or path
// separators once decoded again, and dot segments carrying path parameters
// ("..;x"), which some servers resolve like "..".
func proxyPathSegmentAllowed(segment string) bool {
	for round := 0; round <= maxPathUnescapeRounds; round++ {
		name, _, _ := strings.Cut(segment, ";")
		if name == "." || name == ".." {
			return false
		}
		if strings.ContainsAny(segment, "/\\") {
			return false
		}
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == segment {
			return true
		}
		segment = decoded
	}
	// Still changing after several rounds: nothing legitimate looks like this.
	return false
}

func rewriteUpstreamPath(requestPath, publicBasePath, upstreamBasePath string) string {
	if requestPath == publicBasePath {
		return upstreamBasePath
	}
	// handleProxy rejects such paths already; never build an upstream path
	// from one, whoever the caller is.
	if !proxyPathAllowed(requestPath, publicBasePath) {
		return upstreamBasePath
	}
	suffix := strings.TrimPrefix(requestPath, publicBasePath)
	return joinURLPath(upstreamBasePath, suffix)
}

func joinURLPath(base, suffix string) string {
	switch {
	case base == "":
		base = "/"
	case !strings.HasPrefix(base, "/"):
		base = "/" + base
	}

	if suffix == "" {
		return base
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	if base == "/" {
		return suffix
	}
	return strings.TrimRight(base, "/") + suffix
}

func joinRawQuery(baseQuery, requestQuery string) string {
	switch {
	case baseQuery == "":
		return requestQuery
	case requestQuery == "":
		return baseQuery
	default:
		return baseQuery + "&" + requestQuery
	}
}

func expandHeaderTemplate(templateValue string, route config.Route, identity *auth.Identity) string {
	email, userID := "", ""
	if identity != nil {
		email, userID = identity.Email, identity.UserID
	}
	replacer := strings.NewReplacer(
		"{email}", email,
		"{route_id}", route.ID,
		"{route_path}", route.NormalizedPathPrefix,
		"{user_id}", userID,
	)
	return replacer.Replace(templateValue)
}

// headerTemplateNeedsIdentity reports whether a forward header names the
// calling user and therefore cannot be filled without one.
func headerTemplateNeedsIdentity(templateValue string) bool {
	return strings.Contains(templateValue, "{email}") || strings.Contains(templateValue, "{user_id}")
}

// routeAuthDependsOnUser reports whether the route has forward headers that
// name the user, so an anonymous request may lack what the upstream needs.
func routeAuthDependsOnUser(route config.Route) bool {
	for _, templateValue := range route.ForwardHeaders {
		if headerTemplateNeedsIdentity(templateValue) {
			return true
		}
	}
	return false
}

func bearerToken(headerValue string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(headerValue))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || strings.TrimSpace(fields[1]) == "" {
		return "", errors.New("missing bearer token")
	}
	return fields[1], nil
}

func matchesExactOrChildPath(requestPath, prefix string) bool {
	if requestPath == prefix {
		return true
	}
	if !strings.HasPrefix(requestPath, prefix) {
		return false
	}
	if len(requestPath) == len(prefix) {
		return true
	}
	return requestPath[len(prefix)] == '/'
}

func allowsReadMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

type accessLogResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *accessLogResponseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *accessLogResponseWriter) Write(payload []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(payload)
	w.bytes += n
	return n, err
}

// Flush passes flushes through, so streamed responses (SSE) reach the client
// immediately instead of waiting in the server buffer until the upstream closes.
func (w *accessLogResponseWriter) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *accessLogResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &accessLogResponseWriter{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		log.Printf(
			"access method=%s path=%q status=%d bytes=%d duration_ms=%d remote=%s user_agent=%q",
			r.Method,
			accessLogURI(r.URL),
			rec.status,
			rec.bytes,
			time.Since(start).Milliseconds(),
			r.RemoteAddr,
			r.UserAgent(),
		)
	})
}

// accessLogQueryValues lists the query parameters whose values may appear in
// the access log. Everything else is logged by name only: authorization
// codes, state, tokens and whatever a client passes to an upstream do not
// belong in a log file (RFC 9700, sections 4.3 and 4.5).
var accessLogQueryValues = map[string]bool{
	"client_id":             true,
	"code_challenge_method": true,
	"format":                true,
	"grant_type":            true,
	"resource":              true,
	"response_type":         true,
	"scope":                 true,
}

const accessLogRedacted = "REDACTED"

// accessLogURI renders the request target for the access log with the
// values of all but a few harmless query parameters masked.
func accessLogURI(u *url.URL) string {
	if u == nil {
		return ""
	}
	target := u.EscapedPath()
	if target == "" {
		target = "/"
	}
	if u.RawQuery == "" {
		if u.ForceQuery {
			target += "?"
		}
		return target
	}
	pairs := strings.Split(u.RawQuery, "&")
	for i, pair := range pairs {
		rawKey, _, hasValue := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(rawKey)
		switch {
		case err != nil:
			// Not parseable, so nothing of it is known to be harmless.
			pairs[i] = accessLogRedacted
		case !hasValue:
			// A bare word can be a value in its own right (e.g. "?<token>").
			if !accessLogQueryValues[strings.ToLower(key)] {
				pairs[i] = accessLogRedacted
			}
		case !accessLogQueryValues[strings.ToLower(key)]:
			pairs[i] = rawKey + "=" + accessLogRedacted
		}
	}
	return target + "?" + strings.Join(pairs, "&")
}

func wantsJSON(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "json") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if status == http.StatusNoContent {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}
