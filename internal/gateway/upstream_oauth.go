package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

// Upstream OAuth: for routes with upstream_oauth the gateway is an OAuth
// client of the upstream MCP server (MCP authorization: RFC 9728 protected
// resource metadata, RFC 8414 authorization server metadata, RFC 7591
// dynamic client registration, authorization code with PKCE, RFC 8707
// resource indicators). Every gateway user connects their own account at
// the upstream once; the gateway keeps that user's tokens in the encrypted
// auth store, refreshes them and sends the access token with the user's
// requests. MCP clients keep talking OAuth to the gateway only and never
// see an upstream token.

const (
	upstreamOAuthConnectionsPath = "/account/connections"
	upstreamOAuthConnectPath     = "/account/connections/connect"
	upstreamOAuthDisconnectPath  = "/account/connections/disconnect"
	upstreamOAuthCallbackPath    = "/account/connections/callback"

	upstreamOAuthMetadataTTL    = time.Hour
	upstreamOAuthPendingTTL     = 10 * time.Minute
	upstreamOAuthMaxPending     = 500
	upstreamOAuthMaxPendingUser = 5
	upstreamOAuthRefreshTimeout = 20 * time.Second
	upstreamOAuthRefreshMargin  = 5 * time.Minute
	upstreamOAuthRejectCooldown = time.Minute
	upstreamOAuthHTTPTimeout    = 15 * time.Second
	upstreamOAuthMaxBodyBytes   = 1 << 20
)

// errUpstreamOAuthNotConnected means the user has no usable connection to
// the route's upstream and has to (re)connect in the browser.
var errUpstreamOAuthNotConnected = errors.New("the user has not connected an account at the upstream")

type upstreamOAuthManager struct {
	server     *Server
	httpClient *http.Client

	mu       sync.Mutex
	metadata map[string]upstreamOAuthCachedMetadata // by route ID
	pending  map[string]*upstreamOAuthPending       // by state
	locks    map[string]*sync.Mutex                 // refresh and registration locks
}

// upstreamOAuthMetadata is what discovery found out about a route's upstream.
type upstreamOAuthMetadata struct {
	// Resource is the upstream's resource identifier (RFC 8707).
	Resource              string
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	RegistrationEndpoint  string
	RevocationEndpoint    string
	// IssParameterSupported: the authorization response carries iss (RFC 9207).
	IssParameterSupported bool
	// ExactIssuer: Issuer is the value the server announced, character for
	// character, and iss is compared to it without normalization (routes
	// with an external origin).
	ExactIssuer bool
}

type upstreamOAuthCachedMetadata struct {
	metadata upstreamOAuthMetadata
	// key ties the cache entry to the route settings it was found for.
	key       string
	fetchedAt time.Time
}

type upstreamOAuthPending struct {
	RouteID      string
	UserID       string
	CodeVerifier string
	Next         string
	Issuer       string
	ClientID     string
	ExpiresAt    time.Time
}

// upstreamOAuthEndpointError is an error answer of the upstream's token or
// registration endpoint.
type upstreamOAuthEndpointError struct {
	Status      int
	Code        string
	Description string
	// local: not an answer of the upstream; the gateway found out itself
	// that the stored tokens belong to another client.
	local bool
}

func (e *upstreamOAuthEndpointError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("upstream authorization server answered with status %d", e.Status)
	}
	if e.Description == "" {
		return fmt.Sprintf("upstream authorization server answered %q (status %d)", e.Code, e.Status)
	}
	return fmt.Sprintf("upstream authorization server answered %q: %s (status %d)", e.Code, e.Description, e.Status)
}

// grantEnded reports whether the error means the user's grant is gone for
// good and only a new authorization helps.
func (e *upstreamOAuthEndpointError) grantEnded() bool {
	switch e.Code {
	case "invalid_grant", "invalid_client", "unauthorized_client":
		return true
	}
	return false
}

func newUpstreamOAuthManager(server *Server) *upstreamOAuthManager {
	return &upstreamOAuthManager{
		server: server,
		httpClient: &http.Client{
			Timeout:   upstreamOAuthHTTPTimeout,
			Transport: newUpstreamOAuthTransport(),
			// Discovery documents and token answers are read where they
			// were asked for; a redirect could lead anywhere, also to
			// hosts inside the gateway's network.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		metadata: map[string]upstreamOAuthCachedMetadata{},
		pending:  map[string]*upstreamOAuthPending{},
		locks:    map[string]*sync.Mutex{},
	}
}

type upstreamOAuthHostKey struct{}
type upstreamOAuthInternalOK struct{}

// upstreamOAuthScope says what the gateway's own OAuth calls for a route
// may reach.
type upstreamOAuthScope struct {
	// host is the host of the route's configured upstream.
	host string
	// external and upstream are set for a route with an external origin:
	// calls to external go to upstream instead, see roundTripMapped.
	external *url.URL
	upstream *url.URL
}

// routeExternalOrigin returns the route's upstream_oauth.external_origin,
// nil for a route without one.
func routeExternalOrigin(route config.Route) *url.URL {
	raw := route.UpstreamOAuthExternalOrigin()
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil
	}
	return &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
}

// forRoute marks ctx with the host of the route's configured upstream. Only
// that host may be reached at an internal address; everything an upstream's
// metadata points to has to be on the public internet. For a route with an
// external origin the rule is narrower, see roundTripMapped.
func forRoute(ctx context.Context, route config.Route) context.Context {
	scope := upstreamOAuthScope{}
	parsed, err := url.Parse(route.Upstream)
	if err == nil {
		scope.host = strings.ToLower(parsed.Hostname())
	}
	if route.UpstreamOAuthExternalOrigin() != "" {
		// Never nil here, also not for a value that does not parse: such a
		// route must not fall back to the wider rule of other routes.
		scope.external, scope.upstream = &url.URL{}, &url.URL{}
		if external := routeExternalOrigin(route); external != nil && err == nil && parsed.Host != "" {
			scope.external = external
			scope.upstream = &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
		}
	}
	return context.WithValue(ctx, upstreamOAuthHostKey{}, scope)
}

// upstreamOAuthTransport refuses connections to loopback, private and
// link-local addresses, unless the request goes to the route's configured
// upstream host. The check runs when the connection is made, so a public
// name that resolves to an internal address is caught as well.
type upstreamOAuthTransport struct {
	base *http.Transport
	// direct never uses a forward proxy. It carries the calls of routes
	// with an external origin.
	direct *http.Transport
	// proxy is http.ProxyFromEnvironment outside of tests.
	proxy func(*http.Request) (*url.URL, error)
}

func newUpstreamOAuthTransport() *upstreamOAuthTransport {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			if ok, _ := ctx.Value(upstreamOAuthInternalOK{}).(bool); ok {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || internalAddress(ip) {
				return fmt.Errorf("refusing to connect to the internal address %s named by upstream metadata", host)
			}
			return nil
		},
	}
	t := &upstreamOAuthTransport{proxy: http.ProxyFromEnvironment}
	build := func(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
		return &http.Transport{
			Proxy:                 proxy,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: upstreamOAuthHTTPTimeout,
			MaxIdleConns:          8,
			IdleConnTimeout:       time.Minute,
			// One connection per request: a kept-alive connection would skip
			// the check above for the next request to the same address.
			DisableKeepAlives: true,
		}
	}
	t.base = build(func(req *http.Request) (*url.URL, error) { return t.proxy(req) })
	t.direct = build(nil)
	return t
}

var carrierGradeNAT = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func internalAddress(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || carrierGradeNAT.Contains(ip)
}

func (t *upstreamOAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	scope, _ := ctx.Value(upstreamOAuthHostKey{}).(upstreamOAuthScope)
	if scope.external != nil {
		return t.roundTripMapped(req, scope)
	}
	internalOK := scope.host != "" && strings.EqualFold(req.URL.Hostname(), scope.host)
	if !internalOK {
		// Behind a forward proxy the connection goes to the proxy, which
		// resolves the name itself; the address cannot be checked here.
		if proxyURL, err := t.proxy(req); err == nil && proxyURL != nil {
			internalOK = true
		}
	}
	if internalOK {
		req = req.WithContext(context.WithValue(ctx, upstreamOAuthInternalOK{}, true))
	}
	return t.base.RoundTrip(req)
}

// roundTripMapped carries the calls of a route with an external origin. A
// call to exactly that origin (scheme, host and port) goes to the route's
// upstream instead, with the same path and query: the service names itself
// under an address the gateway cannot or should not reach, and serves the
// same paths at the upstream. Everything else but the upstream's own origin
// is refused, since with an external origin the authorization server has to
// be the service itself. No forward proxy is used: these calls carry the
// authorization code, refresh tokens and the client secret in clear text.
func (t *upstreamOAuthTransport) roundTripMapped(req *http.Request, scope upstreamOAuthScope) (*http.Response, error) {
	if scope.upstream.Host == "" || scope.external.Host == "" {
		return nil, errors.New("the route's upstream or external origin is invalid")
	}
	upstream := config.OriginOf(scope.upstream)
	if config.OriginOf(req.URL) == config.OriginOf(scope.external) {
		mapped := req.Clone(req.Context())
		mapped.URL.Scheme = scope.upstream.Scheme
		mapped.URL.Host = scope.upstream.Host
		mapped.Host = ""
		req = mapped
	}
	if config.OriginOf(req.URL) != upstream {
		return nil, fmt.Errorf("refusing to call %s: a route with an external origin only talks to its own upstream", req.URL.Host)
	}
	return t.direct.RoundTrip(req.WithContext(context.WithValue(req.Context(), upstreamOAuthInternalOK{}, true)))
}

func (m *upstreamOAuthManager) lockFor(key string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	lock, ok := m.locks[key]
	if !ok {
		lock = &sync.Mutex{}
		m.locks[key] = lock
	}
	return lock
}

func (m *upstreamOAuthManager) redirectURI() string {
	return m.server.absoluteURL(upstreamOAuthCallbackPath)
}

// upstreamMCPURL is the address the gateway reaches the route's MCP
// endpoint at.
func upstreamMCPURL(route config.Route) (*url.URL, error) {
	target, err := url.Parse(route.Upstream)
	if err != nil || target.Host == "" {
		return nil, fmt.Errorf("route %q has no valid upstream URL", route.ID)
	}
	target.Path = joinURLPath(target.Path, route.NormalizedUpstreamPath)
	target.RawPath = ""
	target.RawQuery = ""
	target.Fragment = ""
	target.User = nil
	return target, nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// checkUpstreamOAuthURL validates an address taken from the upstream's
// metadata before the gateway talks to it or sends a browser there. It must
// be HTTPS; plain HTTP is only accepted on the upstream's own origin (an
// upstream inside the Docker network).
func checkUpstreamOAuthURL(raw string, upstream *url.URL, what string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("upstream metadata names an invalid %s", what)
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("upstream metadata names a %s with user info or fragment", what)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !sameOrigin(parsed, upstream) {
			return nil, fmt.Errorf("upstream metadata names a %s without HTTPS", what)
		}
	default:
		return nil, fmt.Errorf("upstream metadata names a %s with an unsupported scheme", what)
	}
	return parsed, nil
}

func normalizeIssuer(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/")
}

// getJSON fetches a discovery document. found is false when the address
// does not serve one.
func (m *upstreamOAuthManager) getJSON(ctx context.Context, target string, into any) (found bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, upstreamOAuthMaxBodyBytes))
		return false, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, upstreamOAuthMaxBodyBytes))
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(body, into); err != nil {
		return false, nil
	}
	return true, nil
}

var resourceMetadataParam = regexp.MustCompile(`(?i)resource_metadata\s*=\s*(?:"([^"]*)"|([^\s,]+))`)

// probeResourceMetadataURL asks the MCP endpoint without credentials and
// returns the resource_metadata address of its 401 challenge, if any.
func (m *upstreamOAuthManager) probeResourceMetadataURL(ctx context.Context, mcpURL *url.URL) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mcpURL.String(), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, upstreamOAuthMaxBodyBytes))
	if resp.StatusCode != http.StatusUnauthorized {
		return ""
	}
	for _, challenge := range resp.Header.Values("WWW-Authenticate") {
		if match := resourceMetadataParam.FindStringSubmatch(challenge); match != nil {
			if match[1] != "" {
				return match[1]
			}
			return match[2]
		}
	}
	return ""
}

func wellKnownURL(base *url.URL, name string, withPath bool) string {
	target := url.URL{Scheme: base.Scheme, Host: base.Host, Path: "/.well-known/" + name}
	if suffix := strings.TrimRight(base.Path, "/"); withPath && suffix != "" {
		target.Path += suffix
	}
	return target.String()
}

func (m *upstreamOAuthManager) metadataKey(route config.Route) string {
	return route.Upstream + "\x00" + route.NormalizedUpstreamPath + "\x00" + route.UpstreamOAuthExternalOrigin()
}

func (m *upstreamOAuthManager) forgetMetadata(routeID string) {
	m.mu.Lock()
	delete(m.metadata, routeID)
	m.mu.Unlock()
}

// discover finds the upstream's authorization server and its endpoints.
// Results are cached for a while.
func (m *upstreamOAuthManager) discover(ctx context.Context, route config.Route) (upstreamOAuthMetadata, error) {
	key := m.metadataKey(route)
	m.mu.Lock()
	cached, ok := m.metadata[route.ID]
	m.mu.Unlock()
	if ok && cached.key == key && time.Since(cached.fetchedAt) < upstreamOAuthMetadataTTL {
		return cached.metadata, nil
	}

	metadata, err := m.discoverUncached(ctx, route)
	if err != nil {
		return upstreamOAuthMetadata{}, err
	}
	m.mu.Lock()
	m.metadata[route.ID] = upstreamOAuthCachedMetadata{metadata: metadata, key: key, fetchedAt: time.Now()}
	m.mu.Unlock()
	return metadata, nil
}

func (m *upstreamOAuthManager) discoverUncached(ctx context.Context, route config.Route) (upstreamOAuthMetadata, error) {
	ctx = forRoute(ctx, route)
	mcpURL, err := upstreamMCPURL(route)
	if err != nil {
		return upstreamOAuthMetadata{}, err
	}
	if route.UpstreamOAuthExternalOrigin() != "" {
		return m.discoverExternal(ctx, route, mcpURL)
	}
	origin := &url.URL{Scheme: mcpURL.Scheme, Host: mcpURL.Host}

	// 1. Protected resource metadata (RFC 9728): the address from the 401
	// challenge first, then the well-known locations.
	candidates := []string{}
	if challenged := m.probeResourceMetadataURL(ctx, mcpURL); challenged != "" {
		if parsed, err := url.Parse(challenged); err == nil && parsed.Host != "" && sameOrigin(parsed, mcpURL) {
			candidates = append(candidates, parsed.String())
		}
	}
	candidates = append(candidates,
		wellKnownURL(mcpURL, "oauth-protected-resource", true),
		wellKnownURL(mcpURL, "oauth-protected-resource", false),
	)
	var resourceDoc struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	resourceFound := false
	for _, candidate := range candidates {
		found, err := m.getJSON(ctx, candidate, &resourceDoc)
		if err != nil {
			return upstreamOAuthMetadata{}, fmt.Errorf("the upstream could not be reached for OAuth discovery: %w", err)
		}
		if found && len(resourceDoc.AuthorizationServers) != 0 {
			resourceFound = true
			break
		}
	}

	metadata := upstreamOAuthMetadata{Resource: mcpURL.String()}
	issuer := origin.String()
	if resourceFound {
		issuer = strings.TrimSpace(resourceDoc.AuthorizationServers[0])
		if resource := strings.TrimSpace(resourceDoc.Resource); resource != "" {
			parsed, err := url.Parse(resource)
			if err != nil || !sameOrigin(parsed, mcpURL) {
				return upstreamOAuthMetadata{}, fmt.Errorf("the upstream's protected resource metadata describes another resource (%q)", resource)
			}
			metadata.Resource = resource
		}
	}
	// Without protected resource metadata the upstream's own origin is
	// tried as authorization server, as older MCP servers expect.
	issuerURL, err := checkUpstreamOAuthURL(issuer, mcpURL, "authorization server")
	if err != nil {
		return upstreamOAuthMetadata{}, err
	}

	// 2. Authorization server metadata (RFC 8414, OpenID Connect Discovery).
	serverCandidates := []string{
		wellKnownURL(issuerURL, "oauth-authorization-server", true),
		wellKnownURL(issuerURL, "openid-configuration", true),
	}
	if suffix := strings.TrimRight(issuerURL.Path, "/"); suffix != "" {
		appended := *issuerURL
		appended.Path = suffix + "/.well-known/openid-configuration"
		serverCandidates = append(serverCandidates, appended.String())
	}
	var serverDoc upstreamOAuthServerDoc
	serverFound := false
	for _, candidate := range serverCandidates {
		found, err := m.getJSON(ctx, candidate, &serverDoc)
		if err != nil {
			return upstreamOAuthMetadata{}, fmt.Errorf("the upstream's authorization server could not be reached: %w", err)
		}
		if found && serverDoc.AuthorizationEndpoint != "" && serverDoc.TokenEndpoint != "" {
			serverFound = true
			break
		}
	}
	if !serverFound {
		return upstreamOAuthMetadata{}, fmt.Errorf("the upstream publishes no OAuth authorization server metadata (tried %s)", strings.Join(serverCandidates, ", "))
	}
	if normalizeIssuer(serverDoc.Issuer) != normalizeIssuer(issuerURL.String()) {
		return upstreamOAuthMetadata{}, fmt.Errorf("the authorization server metadata names issuer %q, expected %q", serverDoc.Issuer, issuerURL.String())
	}
	pkce := false
	for _, method := range serverDoc.CodeChallengeMethods {
		if method == "S256" {
			pkce = true
		}
	}
	if !pkce {
		return upstreamOAuthMetadata{}, errors.New("the upstream's authorization server does not announce PKCE with S256, which the gateway requires")
	}
	if _, err := checkUpstreamOAuthURL(serverDoc.AuthorizationEndpoint, mcpURL, "authorization endpoint"); err != nil {
		return upstreamOAuthMetadata{}, err
	}
	if _, err := checkUpstreamOAuthURL(serverDoc.TokenEndpoint, mcpURL, "token endpoint"); err != nil {
		return upstreamOAuthMetadata{}, err
	}
	metadata.Issuer = normalizeIssuer(serverDoc.Issuer)
	metadata.AuthorizationEndpoint = serverDoc.AuthorizationEndpoint
	metadata.TokenEndpoint = serverDoc.TokenEndpoint
	metadata.IssParameterSupported = serverDoc.IssParameterSupported
	if serverDoc.RegistrationEndpoint != "" {
		if _, err := checkUpstreamOAuthURL(serverDoc.RegistrationEndpoint, mcpURL, "registration endpoint"); err == nil {
			metadata.RegistrationEndpoint = serverDoc.RegistrationEndpoint
		}
	}
	if serverDoc.RevocationEndpoint != "" {
		if _, err := checkUpstreamOAuthURL(serverDoc.RevocationEndpoint, mcpURL, "revocation endpoint"); err == nil {
			metadata.RevocationEndpoint = serverDoc.RevocationEndpoint
		}
	}
	return metadata, nil
}

// upstreamOAuthServerDoc is the part of the authorization server metadata
// (RFC 8414) the gateway reads.
type upstreamOAuthServerDoc struct {
	Issuer                 string   `json:"issuer"`
	AuthorizationEndpoint  string   `json:"authorization_endpoint"`
	TokenEndpoint          string   `json:"token_endpoint"`
	RegistrationEndpoint   string   `json:"registration_endpoint"`
	RevocationEndpoint     string   `json:"revocation_endpoint"`
	CodeChallengeMethods   []string `json:"code_challenge_methods_supported"`
	IssParameterSupported  bool     `json:"authorization_response_iss_parameter_supported"`
	ResponseTypesSupported []string `json:"response_types_supported"`
}

// checkExternalOriginURL validates an address from the metadata of a route
// with an external origin: it has to be at exactly that origin.
func checkExternalOriginURL(raw string, external, upstream *url.URL, what string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("upstream metadata names an invalid %s", what)
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("upstream metadata names a %s with user info or fragment", what)
	}
	switch config.OriginOf(parsed) {
	case config.OriginOf(external):
		return parsed, nil
	case config.OriginOf(upstream):
		return nil, fmt.Errorf("upstream metadata names the %s at the route's internal upstream address %s://%s; with upstream_oauth.external_origin it has to be at %s, the address browsers reach the service at", what, parsed.Scheme, parsed.Host, external)
	}
	return nil, fmt.Errorf("upstream metadata names the %s at %s://%s; with upstream_oauth.external_origin only %s is accepted", what, parsed.Scheme, parsed.Host, external)
}

// checkExternalResource validates the resource identifier of a route with
// an external origin: the external origin with the MCP path, or with a
// prefix of that path at a segment boundary (RFC 9728, section 3.3).
func checkExternalResource(resource string, external *url.URL, mcpPath string) error {
	parsed, err := url.Parse(resource)
	if err == nil && parsed.Host != "" && parsed.User == nil && parsed.Fragment == "" && parsed.RawQuery == "" &&
		config.OriginOf(parsed) == config.OriginOf(external) {
		if parsed.Path == mcpPath || strings.HasPrefix(mcpPath, strings.TrimSuffix(parsed.Path, "/")+"/") {
			return nil
		}
	}
	return fmt.Errorf("the upstream's protected resource metadata describes another resource (%q), expected %s or a path prefix of it", resource, external.String()+mcpPath)
}

// discoverExternal is discovery for a route with an external origin. The
// upstream names itself, as resource, issuer and endpoints, under that
// origin; the gateway reads the documents at the upstream (the transport
// maps the calls) and accepts nothing that lies elsewhere. Who the issuer
// is therefore follows from the route's configuration, not from TLS.
func (m *upstreamOAuthManager) discoverExternal(ctx context.Context, route config.Route, mcpURL *url.URL) (upstreamOAuthMetadata, error) {
	external := routeExternalOrigin(route)
	upstream, err := url.Parse(route.Upstream)
	if external == nil || err != nil {
		return upstreamOAuthMetadata{}, fmt.Errorf("route %q has no valid upstream_oauth.external_origin", route.ID)
	}
	if strings.Trim(upstream.Path, "/") != "" {
		return upstreamOAuthMetadata{}, fmt.Errorf("route %q cannot combine upstream_oauth.external_origin with a base path in upstream", route.ID)
	}
	upstream = &url.URL{Scheme: upstream.Scheme, Host: upstream.Host}
	externalMCP := &url.URL{Scheme: external.Scheme, Host: external.Host, Path: route.NormalizedUpstreamPath}

	// 1. Protected resource metadata (RFC 9728).
	candidates := []string{}
	if challenged := m.probeResourceMetadataURL(ctx, mcpURL); challenged != "" {
		if parsed, err := url.Parse(challenged); err == nil && parsed.Host != "" && parsed.User == nil {
			if origin := config.OriginOf(parsed); origin == config.OriginOf(external) || origin == config.OriginOf(upstream) {
				candidates = append(candidates, parsed.String())
			}
		}
	}
	candidates = append(candidates,
		wellKnownURL(externalMCP, "oauth-protected-resource", true),
		wellKnownURL(externalMCP, "oauth-protected-resource", false),
	)
	var resourceDoc struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	resourceFound := false
	for _, candidate := range candidates {
		found, err := m.getJSON(ctx, candidate, &resourceDoc)
		if err != nil {
			return upstreamOAuthMetadata{}, fmt.Errorf("the upstream could not be reached for OAuth discovery: %w", err)
		}
		if found && len(resourceDoc.AuthorizationServers) != 0 {
			resourceFound = true
			break
		}
	}

	metadata := upstreamOAuthMetadata{Resource: externalMCP.String(), ExactIssuer: true}
	issuer := external.String()
	if resourceFound {
		issuer = resourceDoc.AuthorizationServers[0]
		if resourceDoc.Resource != "" {
			if err := checkExternalResource(resourceDoc.Resource, external, route.NormalizedUpstreamPath); err != nil {
				return upstreamOAuthMetadata{}, err
			}
			// Sent as it was announced (RFC 8707).
			metadata.Resource = resourceDoc.Resource
		}
	}
	issuerURL, err := checkExternalOriginURL(issuer, external, upstream, "authorization server")
	if err != nil {
		return upstreamOAuthMetadata{}, err
	}
	if issuerURL.RawQuery != "" {
		return upstreamOAuthMetadata{}, errors.New("upstream metadata names an authorization server with a query")
	}

	// 2. Authorization server metadata (RFC 8414, OpenID Connect Discovery).
	serverCandidates := []string{
		wellKnownURL(issuerURL, "oauth-authorization-server", true),
		wellKnownURL(issuerURL, "openid-configuration", true),
	}
	if suffix := strings.TrimRight(issuerURL.Path, "/"); suffix != "" {
		appended := *issuerURL
		appended.Path = suffix + "/.well-known/openid-configuration"
		serverCandidates = append(serverCandidates, appended.String())
	}
	var serverDoc upstreamOAuthServerDoc
	serverFound := false
	for _, candidate := range serverCandidates {
		found, err := m.getJSON(ctx, candidate, &serverDoc)
		if err != nil {
			return upstreamOAuthMetadata{}, fmt.Errorf("the upstream's authorization server could not be reached: %w", err)
		}
		if found && serverDoc.AuthorizationEndpoint != "" && serverDoc.TokenEndpoint != "" {
			serverFound = true
			break
		}
	}
	if !serverFound {
		return upstreamOAuthMetadata{}, fmt.Errorf("the upstream publishes no OAuth authorization server metadata (tried %s, read at the route's upstream)", strings.Join(serverCandidates, ", "))
	}
	// Character for character (RFC 8414 section 3.3, RFC 9207).
	if serverDoc.Issuer != issuer {
		return upstreamOAuthMetadata{}, fmt.Errorf("the authorization server metadata names issuer %q, expected %q", serverDoc.Issuer, issuer)
	}
	if !slices.Contains(serverDoc.CodeChallengeMethods, "S256") {
		return upstreamOAuthMetadata{}, errors.New("the upstream's authorization server does not announce PKCE with S256, which the gateway requires")
	}
	if _, err := checkExternalOriginURL(serverDoc.AuthorizationEndpoint, external, upstream, "authorization endpoint"); err != nil {
		return upstreamOAuthMetadata{}, err
	}
	if _, err := checkExternalOriginURL(serverDoc.TokenEndpoint, external, upstream, "token endpoint"); err != nil {
		return upstreamOAuthMetadata{}, err
	}
	metadata.Issuer = serverDoc.Issuer
	metadata.AuthorizationEndpoint = serverDoc.AuthorizationEndpoint
	metadata.TokenEndpoint = serverDoc.TokenEndpoint
	metadata.IssParameterSupported = serverDoc.IssParameterSupported
	// Optional endpoints elsewhere are ignored, like invalid ones.
	if serverDoc.RegistrationEndpoint != "" {
		if _, err := checkExternalOriginURL(serverDoc.RegistrationEndpoint, external, upstream, "registration endpoint"); err == nil {
			metadata.RegistrationEndpoint = serverDoc.RegistrationEndpoint
		}
	}
	if serverDoc.RevocationEndpoint != "" {
		if _, err := checkExternalOriginURL(serverDoc.RevocationEndpoint, external, upstream, "revocation endpoint"); err == nil {
			metadata.RevocationEndpoint = serverDoc.RevocationEndpoint
		}
	}
	return metadata, nil
}

// errUpstreamOAuthClientSecretMissing: the route names a client secret that
// the route secrets file does not hold. The gateway then does not act as
// that client at all, in particular not without the secret.
var errUpstreamOAuthClientSecretMissing = errors.New("the client secret of the route's upstream OAuth client is not in the route secrets file")

// configuredClient returns the client named in the route with
// upstream_oauth.client_id. configured is false for a route without one. A
// confidential client whose secret is missing is an error, never a public
// client. Error texts name the key, never a value.
func (m *upstreamOAuthManager) configuredClient(route config.Route, issuer string) (client auth.UpstreamOAuthClient, configured bool, err error) {
	if route.UpstreamOAuth == nil {
		return auth.UpstreamOAuthClient{}, false, nil
	}
	clientID := strings.TrimSpace(route.UpstreamOAuth.ClientID)
	key := route.UpstreamOAuth.ClientSecretKey
	if clientID == "" {
		if key != "" {
			return auth.UpstreamOAuthClient{}, true, errors.New("upstream_oauth.client_secret_key needs upstream_oauth.client_id")
		}
		return auth.UpstreamOAuthClient{}, false, nil
	}
	client = auth.UpstreamOAuthClient{Issuer: issuer, ClientID: clientID, AuthMethod: "none", RedirectURI: m.redirectURI()}
	if key == "" {
		return client, true, nil
	}
	secret, ok := m.server.routeSecrets.Lookup(key)
	if !ok {
		return auth.UpstreamOAuthClient{}, true, fmt.Errorf("%w (key %s)", errUpstreamOAuthClientSecretMissing, key)
	}
	client.ClientSecret = secret
	client.AuthMethod = route.UpstreamOAuth.EffectiveTokenEndpointAuthMethod()
	return client, true, nil
}

// client returns the gateway's client at the upstream's authorization
// server: the one named in the route, the stored registration, or a new
// dynamic registration. Registering again would orphan every user's grant,
// so it only happens when issuer or callback address changed.
func (m *upstreamOAuthManager) client(ctx context.Context, route config.Route, metadata upstreamOAuthMetadata) (auth.UpstreamOAuthClient, error) {
	ctx = forRoute(ctx, route)
	redirectURI := m.redirectURI()
	if configured, ok, err := m.configuredClient(route, metadata.Issuer); ok {
		return configured, err
	}

	lock := m.lockFor("register\x00" + route.ID)
	lock.Lock()
	defer lock.Unlock()

	if stored, ok := m.server.authManager.RouteUpstreamOAuthClient(route.ID); ok && stored.Issuer == metadata.Issuer && stored.RedirectURI == redirectURI {
		return stored, nil
	}
	if metadata.RegistrationEndpoint == "" {
		return auth.UpstreamOAuthClient{}, errors.New("the upstream's authorization server offers no dynamic client registration; register a client by hand and set upstream_oauth.client_id (and upstream_oauth.client_secret_key if it has a secret)")
	}

	name := strings.TrimSpace(m.server.cfg.AccountPortalTitle)
	if name == "" {
		name = "MCP OAuth Gateway"
	}
	payload, err := json.Marshal(map[string]any{
		"client_name":                name,
		"client_uri":                 strings.TrimRight(m.server.cfg.PublicBaseURL, "/"),
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		return auth.UpstreamOAuthClient{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, metadata.RegistrationEndpoint, strings.NewReader(string(payload)))
	if err != nil {
		return auth.UpstreamOAuthClient{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return auth.UpstreamOAuthClient{}, fmt.Errorf("client registration at the upstream failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, upstreamOAuthMaxBodyBytes))
	if err != nil {
		return auth.UpstreamOAuthClient{}, fmt.Errorf("client registration at the upstream failed: %w", err)
	}
	var registered struct {
		ClientID                string `json:"client_id"`
		ClientSecret            string `json:"client_secret"`
		TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
		Error                   string `json:"error"`
		ErrorDescription        string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &registered)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return auth.UpstreamOAuthClient{}, fmt.Errorf("client registration at the upstream failed: %w", &upstreamOAuthEndpointError{Status: resp.StatusCode, Code: registered.Error, Description: registered.ErrorDescription})
	}
	if strings.TrimSpace(registered.ClientID) == "" {
		return auth.UpstreamOAuthClient{}, errors.New("client registration at the upstream returned no client_id")
	}
	client := auth.UpstreamOAuthClient{
		Issuer:       metadata.Issuer,
		ClientID:     registered.ClientID,
		RedirectURI:  redirectURI,
		AuthMethod:   "none",
		RegisteredAt: time.Now().Unix(),
	}
	// An authorization server may hand out a secret although a public
	// client was asked for; then it expects the secret back.
	if registered.ClientSecret != "" {
		client.ClientSecret = registered.ClientSecret
		client.AuthMethod = "client_secret_basic"
		if registered.TokenEndpointAuthMethod == "client_secret_post" {
			client.AuthMethod = "client_secret_post"
		}
	}
	if err := m.server.authManager.SetRouteUpstreamOAuthClient(route.ID, client); err != nil {
		return auth.UpstreamOAuthClient{}, err
	}
	log.Printf("upstream oauth: registered the gateway as client at issuer=%s for route=%s", metadata.Issuer, route.ID)
	return client, nil
}

type upstreamOAuthTokenResponse struct {
	AccessToken   string      `json:"access_token"`
	TokenType     string      `json:"token_type"`
	ExpiresIn     json.Number `json:"expires_in"`
	RefreshToken  string      `json:"refresh_token"`
	Scope         string      `json:"scope"`
	WorkspaceName string      `json:"workspace_name"`
}

// tokenRequest posts form to a token style endpoint with the client's
// authentication.
func (m *upstreamOAuthManager) tokenRequest(ctx context.Context, endpoint string, client auth.UpstreamOAuthClient, form url.Values) (*upstreamOAuthTokenResponse, error) {
	form.Set("client_id", client.ClientID)
	if client.AuthMethod == "client_secret_post" {
		form.Set("client_secret", client.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if client.AuthMethod == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(client.ClientID), url.QueryEscape(client.ClientSecret))
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, upstreamOAuthMaxBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var failure struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &failure)
		return nil, &upstreamOAuthEndpointError{Status: resp.StatusCode, Code: failure.Error, Description: failure.ErrorDescription}
	}
	var token upstreamOAuthTokenResponse
	if err := json.Unmarshal(body, &token); err != nil {
		// Some servers quote expires_in; everything else must be JSON.
		return nil, errors.New("the upstream's token endpoint returned no valid JSON")
	}
	if token.AccessToken == "" {
		return nil, errors.New("the upstream's token endpoint returned no access token")
	}
	if token.TokenType != "" && !strings.EqualFold(token.TokenType, "Bearer") {
		return nil, fmt.Errorf("the upstream issued a %q token, only Bearer tokens are supported", token.TokenType)
	}
	return &token, nil
}

func (t *upstreamOAuthTokenResponse) expiresAt(now time.Time) int64 {
	seconds, err := t.ExpiresIn.Float64()
	if err != nil || seconds <= 0 {
		return 0
	}
	return now.Add(time.Duration(seconds) * time.Second).Unix()
}

func randomURLToken(numBytes int) (string, error) {
	raw := make([]byte, numBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// begin prepares an authorization request for the user and returns the
// address to send the browser to.
func (m *upstreamOAuthManager) begin(ctx context.Context, route config.Route, identity *auth.Identity, next string) (string, error) {
	metadata, err := m.discover(ctx, route)
	if err != nil {
		return "", err
	}
	client, err := m.client(ctx, route, metadata)
	if err != nil {
		return "", err
	}
	state, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(verifier))

	target, err := url.Parse(metadata.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	query := target.Query()
	query.Set("response_type", "code")
	query.Set("client_id", client.ClientID)
	query.Set("redirect_uri", client.RedirectURI)
	query.Set("state", state)
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	query.Set("code_challenge_method", "S256")
	query.Set("resource", metadata.Resource)
	if scope := route.UpstreamOAuth.Scope; scope != "" {
		query.Set("scope", scope)
	}
	target.RawQuery = query.Encode()

	now := time.Now()
	m.mu.Lock()
	for key, pending := range m.pending {
		if now.After(pending.ExpiresAt) {
			delete(m.pending, key)
		}
	}
	// A user who keeps clicking replaces their own oldest attempts and
	// cannot use up the room of everyone else.
	own := []string{}
	for key, pending := range m.pending {
		if pending.UserID == identity.UserID {
			own = append(own, key)
		}
	}
	sort.Slice(own, func(i, j int) bool { return m.pending[own[i]].ExpiresAt.Before(m.pending[own[j]].ExpiresAt) })
	for len(own) >= upstreamOAuthMaxPendingUser {
		delete(m.pending, own[0])
		own = own[1:]
	}
	if len(m.pending) >= upstreamOAuthMaxPending {
		m.mu.Unlock()
		return "", errors.New("too many authorizations are in progress, try again in a few minutes")
	}
	m.pending[state] = &upstreamOAuthPending{
		RouteID:      route.ID,
		UserID:       identity.UserID,
		CodeVerifier: verifier,
		Next:         next,
		Issuer:       metadata.Issuer,
		ClientID:     client.ClientID,
		ExpiresAt:    now.Add(upstreamOAuthPendingTTL),
	}
	m.mu.Unlock()
	return target.String(), nil
}

// takePending returns the authorization that state belongs to, once.
func (m *upstreamOAuthManager) takePending(state string) *upstreamOAuthPending {
	if state == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pending, ok := m.pending[state]
	if !ok {
		return nil
	}
	delete(m.pending, state)
	if time.Now().After(pending.ExpiresAt) {
		return nil
	}
	return pending
}

// complete exchanges the authorization code and stores the user's tokens.
func (m *upstreamOAuthManager) complete(ctx context.Context, route config.Route, pending *upstreamOAuthPending, code string) error {
	metadata, err := m.discover(ctx, route)
	if err != nil {
		return err
	}
	client, err := m.client(ctx, route, metadata)
	if err != nil {
		return err
	}
	if metadata.Issuer != pending.Issuer || client.ClientID != pending.ClientID {
		return errors.New("the upstream's OAuth settings changed while the authorization was in progress")
	}
	mcpURL, err := upstreamMCPURL(route)
	if err != nil {
		return err
	}
	token, err := m.tokenRequest(forRoute(ctx, route), metadata.TokenEndpoint, client, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {client.RedirectURI},
		"code_verifier": {pending.CodeVerifier},
		"resource":      {metadata.Resource},
	})
	if err != nil {
		return err
	}
	now := time.Now()
	return m.server.authManager.SetRouteUserUpstreamOAuth(route.ID, pending.UserID, auth.UpstreamOAuthToken{
		AccessToken:    token.AccessToken,
		RefreshToken:   token.RefreshToken,
		Scope:          token.Scope,
		Issuer:         metadata.Issuer,
		ClientID:       client.ClientID,
		Upstream:       mcpURL.String(),
		ExternalOrigin: route.UpstreamOAuthExternalOrigin(),
		ExpiresAt:      token.expiresAt(now),
		ConnectedAt:    now.Unix(),
		Account:        strings.TrimSpace(token.WorkspaceName),
	})
}

func upstreamTokenNeedsRefresh(token auth.UpstreamOAuthToken, now time.Time) bool {
	return token.ExpiresAt != 0 && now.Add(upstreamOAuthRefreshMargin).Unix() >= token.ExpiresAt
}

// connected reports whether the user has a connection to the route's
// upstream. It does not check that the upstream still accepts it.
func (m *upstreamOAuthManager) connected(route config.Route, identity *auth.Identity) bool {
	if identity == nil {
		return false
	}
	_, ok := m.userToken(route, identity.UserID)
	return ok
}

// userToken returns the user's connection, but only if it was made for the
// address the route points to now. Tokens obtained for another upstream are
// deleted instead of being sent to the new one.
func (m *upstreamOAuthManager) userToken(route config.Route, userID string) (auth.UpstreamOAuthToken, bool) {
	token, ok := m.server.authManager.RouteUserUpstreamOAuth(route.ID, userID)
	if !ok {
		return auth.UpstreamOAuthToken{}, false
	}
	mcpURL, err := upstreamMCPURL(route)
	if err != nil || token.Upstream != mcpURL.String() || token.ExternalOrigin != route.UpstreamOAuthExternalOrigin() {
		log.Printf("upstream oauth: dropping connection of user=%s, route=%s points to another upstream now", userID, route.ID)
		_ = m.server.authManager.DeleteRouteUserUpstreamOAuth(route.ID, userID)
		return auth.UpstreamOAuthToken{}, false
	}
	return token, true
}

// accessToken returns the access token to send to the route's upstream for
// identity, refreshing it first when it is about to expire.
func (m *upstreamOAuthManager) accessToken(ctx context.Context, route config.Route, identity *auth.Identity) (string, error) {
	if identity == nil || identity.UserID == "" {
		return "", errUpstreamOAuthNotConnected
	}
	manager := m.server.authManager
	token, ok := m.userToken(route, identity.UserID)
	if !ok {
		return "", errUpstreamOAuthNotConnected
	}
	if !upstreamTokenNeedsRefresh(token, time.Now()) {
		return token.AccessToken, nil
	}

	// The upstream retires a refresh token when it is used: one refresh
	// per connection at a time, and everyone else waits for its result.
	lock := m.lockFor("refresh\x00" + route.ID + "\x00" + identity.UserID)
	lock.Lock()
	defer lock.Unlock()

	token, ok = m.userToken(route, identity.UserID)
	if !ok {
		return "", errUpstreamOAuthNotConnected
	}
	now := time.Now()
	if !upstreamTokenNeedsRefresh(token, now) {
		return token.AccessToken, nil
	}
	expired := now.Unix() >= token.ExpiresAt
	if token.RefreshToken == "" {
		if !expired {
			return token.AccessToken, nil
		}
		_ = manager.DeleteRouteUserUpstreamOAuth(route.ID, identity.UserID)
		return "", errUpstreamOAuthNotConnected
	}

	// The refresh must finish even if the client that happened to trigger
	// it hangs up: the upstream may already have retired the old refresh
	// token, and the new one has to be stored.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), upstreamOAuthRefreshTimeout)
	defer cancel()
	refreshed, err := m.refresh(refreshCtx, route, token)
	if err != nil {
		var endpointErr *upstreamOAuthEndpointError
		if errors.As(err, &endpointErr) && endpointErr.grantEnded() && !clientSecretRejected(route, endpointErr) {
			log.Printf("upstream oauth: connection ended route=%s user=%s reason=%s", route.ID, identity.UserID, endpointErr.Code)
			_ = manager.DeleteRouteUserUpstreamOAuth(route.ID, identity.UserID)
			return "", errUpstreamOAuthNotConnected
		}
		log.Printf("upstream oauth: refresh failed route=%s user=%s err=%v", route.ID, identity.UserID, err)
		if !expired {
			// Still valid for a moment; the next request tries again.
			return token.AccessToken, nil
		}
		return "", fmt.Errorf("the upstream access token could not be refreshed: %w", err)
	}
	if err := manager.SetRouteUserUpstreamOAuth(route.ID, identity.UserID, refreshed); err != nil {
		return "", err
	}
	return refreshed.AccessToken, nil
}

// clientSecretRejected reports whether the upstream refused the route's
// confidential client itself. That is a wrong or outdated secret in the
// route secrets file, a configuration error that is fixed there. The users'
// grants are not affected by it and must survive it: deleting them would
// disconnect every user of the route, and with an external origin they can
// only reconnect from the LAN or VPN.
func clientSecretRejected(route config.Route, err *upstreamOAuthEndpointError) bool {
	return err.Code == "invalid_client" && !err.local && route.UpstreamOAuthClientSecretKey() != ""
}

func (m *upstreamOAuthManager) refresh(ctx context.Context, route config.Route, token auth.UpstreamOAuthToken) (auth.UpstreamOAuthToken, error) {
	metadata, err := m.discover(ctx, route)
	if err != nil {
		return auth.UpstreamOAuthToken{}, err
	}
	client, err := m.client(ctx, route, metadata)
	if err != nil {
		return auth.UpstreamOAuthToken{}, err
	}
	if client.Issuer != token.Issuer || client.ClientID != token.ClientID {
		// The tokens belong to a registration that no longer exists.
		return auth.UpstreamOAuthToken{}, &upstreamOAuthEndpointError{Status: http.StatusBadRequest, Code: "invalid_client", Description: "the gateway's client registration changed", local: true}
	}
	response, err := m.tokenRequest(forRoute(ctx, route), metadata.TokenEndpoint, client, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token.RefreshToken},
		"resource":      {metadata.Resource},
	})
	if err != nil {
		return auth.UpstreamOAuthToken{}, err
	}
	now := time.Now()
	token.AccessToken = response.AccessToken
	if response.RefreshToken != "" {
		token.RefreshToken = response.RefreshToken
	}
	if response.Scope != "" {
		token.Scope = response.Scope
	}
	token.ExpiresAt = response.expiresAt(now)
	token.RefreshedAt = now.Unix()
	return token, nil
}

// noteRejected is called when the upstream answered 401 to the user's
// access token. The token is marked as expired so the next request
// refreshes it; without a refresh token the connection is over.
func (m *upstreamOAuthManager) noteRejected(route config.Route, identity *auth.Identity) {
	if identity == nil || identity.UserID == "" {
		return
	}
	manager := m.server.authManager
	token, ok := m.userToken(route, identity.UserID)
	if !ok {
		return
	}
	now := time.Now()
	issued := max(token.ConnectedAt, token.RefreshedAt)
	if now.Unix()-issued < int64(upstreamOAuthRejectCooldown.Seconds()) {
		// A token this fresh is not rejected for its age. Refreshing again
		// would only burn refresh tokens.
		return
	}
	if token.RefreshToken == "" {
		_ = manager.DeleteRouteUserUpstreamOAuth(route.ID, identity.UserID)
		return
	}
	token.ExpiresAt = now.Unix()
	_ = manager.SetRouteUserUpstreamOAuth(route.ID, identity.UserID, token)
}

// disconnect removes the user's connection and, where the upstream offers
// it, revokes the tokens there (RFC 7009, best effort).
func (m *upstreamOAuthManager) disconnect(ctx context.Context, route config.Route, userID string) error {
	manager := m.server.authManager
	// A connection made for another upstream is only deleted, never
	// revoked at the address the route points to now.
	token, ok := m.userToken(route, userID)
	if !ok {
		return nil
	}
	if err := manager.DeleteRouteUserUpstreamOAuth(route.ID, userID); err != nil {
		return err
	}
	metadata, err := m.discover(ctx, route)
	if err != nil || metadata.RevocationEndpoint == "" {
		return nil
	}
	client, ok := manager.RouteUpstreamOAuthClient(route.ID)
	if configured, isConfigured, err := m.configuredClient(route, metadata.Issuer); isConfigured {
		if err != nil {
			// Deleted here, but not revoked there: without its secret the
			// client cannot authenticate at the revocation endpoint.
			log.Printf("upstream oauth: tokens not revoked at the upstream route=%s err=%v", route.ID, err)
			return nil
		}
		client, ok = configured, true
	}
	if !ok || client.ClientID != token.ClientID {
		return nil
	}
	revoke := token.RefreshToken
	hint := "refresh_token"
	if revoke == "" {
		revoke, hint = token.AccessToken, "access_token"
	}
	form := url.Values{"token": {revoke}, "token_type_hint": {hint}, "client_id": {client.ClientID}}
	if client.AuthMethod == "client_secret_post" {
		form.Set("client_secret", client.ClientSecret)
	}
	req, err := http.NewRequestWithContext(forRoute(ctx, route), http.MethodPost, metadata.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if client.AuthMethod == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(client.ClientID), url.QueryEscape(client.ClientSecret))
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		log.Printf("upstream oauth: revocation failed route=%s err=%v", route.ID, err)
		return nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, upstreamOAuthMaxBodyBytes))
	_ = resp.Body.Close()
	return nil
}

type upstreamAccessTokenKey struct{}

// upstreamOAuthConnectURL is where a user connects their account for route.
func (s *Server) upstreamOAuthConnectURL(route config.Route) string {
	return s.absoluteURL(upstreamOAuthConnectionsPath) + "?route=" + url.QueryEscape(route.ID)
}

// writeUpstreamAuthorizationRequired answers a request the gateway cannot
// forward because the user has not connected an account at the upstream.
// The client's gateway token is fine, so this is not a 401.
func (s *Server) writeUpstreamAuthorizationRequired(w http.ResponseWriter, route config.Route) {
	w.Header().Set("Cache-Control", "no-store")
	body := map[string]any{
		"error":             "upstream_authorization_required",
		"error_description": fmt.Sprintf("this MCP server needs your own account at the upstream service; open %s in a browser, connect it and try again", s.upstreamOAuthConnectURL(route)),
		"connect_url":       s.upstreamOAuthConnectURL(route),
	}
	if route.UpstreamOAuthExternalOrigin() != "" {
		body["error_description"] = fmt.Sprintf("this MCP server needs your own account at the upstream service; open %s in a browser, connect it and try again. %s", s.upstreamOAuthConnectURL(route), upstreamOAuthLANOnlyHintEN)
		body["connect_lan_only"] = true
		body["connect_hint"] = upstreamOAuthLANOnlyHintEN
	}
	writeJSON(w, http.StatusForbidden, body)
}

// A route with an external origin sends the browser to an address that only
// exists in the local network of the service.
const (
	upstreamOAuthLANOnlyHintEN = "Connecting is only possible from the LAN/VPN of the service: its sign-in page is not reachable from the internet. Once connected, the server works from anywhere."
	upstreamOAuthLANOnlyHintDE = "Verbinden nur im LAN/VPN moeglich: Die Anmeldeseite dieses Dienstes ist aus dem Internet nicht erreichbar. Nach dem Verbinden funktioniert der Server von ueberall."
)
