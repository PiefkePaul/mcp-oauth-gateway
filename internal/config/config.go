package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultListenAddr          = ":8080"
	defaultRoutesPath          = "/config/routes.yaml"
	defaultAuthStorePath       = "/data/auth-store.enc"
	defaultDockerHost          = "unix:///var/run/docker.sock"
	defaultBuildWorkDir        = "/data/builds"
	defaultOpenAPIStoreDir     = "/data/openapi"
	defaultRouteSecretsReload  = 10 * time.Second
	defaultStdioStoreDir       = "/data/stdio-mcp"
	defaultBuildMaxArtifactMB  = 100
	defaultAccessTokenTTL      = time.Hour
	defaultRefreshTokenTTL     = 30 * 24 * time.Hour
	defaultRefreshReuseGrace   = 30 * time.Second
	defaultAuthorizationTTL    = 10 * time.Minute
	defaultSessionTTL          = 30 * 24 * time.Hour
	defaultAdminSessionTTL     = 7 * 24 * time.Hour
	defaultAdminReconfirmAfter = 12 * time.Hour
	defaultAccountPortalTitle  = "MCP Gateway"
	defaultAuthenticatedUserID = "X-MCP-Authenticated-User-ID"
	defaultAuthenticatedEmail  = "X-MCP-Authenticated-Email"
)

type Config struct {
	ListenAddr          string
	PublicBaseURL       string
	RoutesPath          string
	AccountPortalTitle  string
	AllowSelfSignup     bool
	AccessLog           bool
	BootstrapEmail      string
	BootstrapPassword   string
	AllowedEmails       []string
	AllowedEmailDomains []string
	Auth                AuthConfig
	DockerManagement    DockerManagementConfig
	BuildManagement     BuildManagementConfig
	StdioInstaller      StdioInstallerConfig
	StdioSessions       StdioSessionConfig
	HealthCheck         HealthCheckConfig
	OpenAPIStoreDir     string
	RouteSecrets        RouteSecretsConfig
	SecretBroker        SecretBrokerConfig
	Routes              []Route
}

// HealthCheckConfig controls the background reachability check of routes.
type HealthCheckConfig struct {
	Enabled  bool
	Interval time.Duration
}

// StdioSessionConfig bounds native STDIO MCP processes. Zero values fall
// back to the gateway defaults.
type StdioSessionConfig struct {
	IdleTimeout        time.Duration
	MaxSessionsPerUser int // per agent (user plus login or token) and route
	MaxSessionsRoute   int
}

type AuthConfig struct {
	StorePath              string
	MasterKey              []byte
	AccessTokenTTL         time.Duration
	RefreshTokenTTL        time.Duration
	RefreshTokenReuseGrace time.Duration
	AuthorizationCodeTTL   time.Duration
	SessionTTL             time.Duration
	AdminSessionTTL        time.Duration
	AdminReconfirmAfter    time.Duration
	AllowedRedirectOrigins []string
	// AllowUnboundTokens lets OAuth tokens be valid on every route again
	// instead of only on the MCP server they were issued for.
	AllowUnboundTokens bool
	// AllowUnboundPersonalTokens keeps personal tokens that were created
	// without a route list valid on every route. It exists for the move to
	// route-bound personal tokens and is meant to be switched off once the
	// old tokens are replaced.
	AllowUnboundPersonalTokens bool
	// LazyClientRegistration is "off", "allowlist" or "open"; see the auth
	// package.
	LazyClientRegistration string
	// RequireSecondFactor is "off", "admins" or "all": who must have a
	// second factor to sign in in the browser.
	RequireSecondFactor string
	// TrustedProxies are the peers whose forwarding headers are believed
	// when throttling by client address; empty means loopback and private
	// networks.
	TrustedProxies []netip.Prefix
	// ClientIPHeader optionally names a header from a trusted proxy that
	// carries the client address, e.g. CF-Connecting-IP.
	ClientIPHeader string
}

// ForwardHeaderSecretMarker stands in routes.yaml for a forward header value
// that is kept in the encrypted auth store instead.
const ForwardHeaderSecretMarker = "{gateway-secret}"

type DockerManagementConfig struct {
	Enabled         bool
	Host            string
	DefaultNetworks []string
	RestartPolicy   string
}

type BuildManagementConfig struct {
	Enabled              bool
	WorkDir              string
	MaxArtifactBytes     int64
	AllowedDownloadHosts []string
	AllowAnyDownloadHost bool
	DefaultBaseImage     string
	AllowedBaseImages    []string
}

type StdioInstallerConfig struct {
	Enabled              bool
	StoreDir             string
	MaxArtifactBytes     int64
	AllowedDownloadHosts []string
	AllowAnyDownloadHost bool
}

type Route struct {
	ID                  string            `yaml:"id"`
	DisplayName         string            `yaml:"display_name"`
	Transport           string            `yaml:"transport,omitempty"`
	PathPrefix          string            `yaml:"path_prefix"`
	Upstream            string            `yaml:"upstream,omitempty"`
	UpstreamMCPPath     string            `yaml:"upstream_mcp_path,omitempty"`
	ScopesSupported     []string          `yaml:"scopes_supported"`
	PassAuthorization   bool              `yaml:"pass_authorization_header"`
	ForwardHeaders      map[string]string `yaml:"forward_headers"`
	UpstreamEnvironment map[string]string `yaml:"upstream_environment"`
	// UpstreamBearerKey names the entry of the route secrets file that
	// holds this route's upstream bearer. Empty means the name derived
	// from the route id, see UpstreamBearerSecretKey.
	UpstreamBearerKey string `yaml:"upstream_bearer_key,omitempty"`
	// UpstreamOAuth makes the gateway an OAuth client of the upstream: every
	// gateway user connects their own account there and the gateway sends
	// that user's access token. Only for HTTP routes.
	UpstreamOAuth         *RouteUpstreamOAuth `yaml:"upstream_oauth,omitempty"`
	Access                RouteAccess         `yaml:"access"`
	Deployment            *RouteDeployment    `yaml:"deployment,omitempty"`
	Stdio                 *RouteStdio         `yaml:"stdio,omitempty"`
	OpenAPI               *RouteOpenAPI       `yaml:"openapi,omitempty"`
	ResourceDocumentation string              `yaml:"resource_documentation"`
	Notes                 string              `yaml:"notes"`
	// OpenAPISessionMode controls the MCP-to-OpenAPI adapter: "pooled"
	// (default) keeps one MCP session per agent, "per_request" opens a fresh
	// session for every OpenAPI call.
	OpenAPISessionMode     string `yaml:"openapi_session_mode,omitempty"`
	NormalizedPathPrefix   string `yaml:"-"`
	NormalizedUpstreamPath string `yaml:"-"`
}

const (
	OpenAPISessionPooled     = "pooled"
	OpenAPISessionPerRequest = "per_request"
)

// RouteUpstreamOAuth configures OAuth towards an upstream that is itself
// an OAuth protected MCP server, e.g. a hosted one. Endpoints are found by
// discovery (RFC 9728, RFC 8414); the gateway registers itself with
// dynamic client registration unless ClientID names a client that was
// registered by hand.
type RouteUpstreamOAuth struct {
	Enabled bool `yaml:"enabled"`
	// Scope is sent with the authorization request. Empty leaves the
	// choice to the upstream.
	Scope string `yaml:"scope,omitempty"`
	// ClientID is a client registered by hand at the upstream's
	// authorization server with the gateway's callback URL. Without
	// ClientSecretKey it is a public client (no secret).
	ClientID string `yaml:"client_id,omitempty"`
	// ClientSecretKey makes ClientID a confidential client: it names the
	// entry of the route secrets file that holds the client secret. The
	// secret itself never appears in routes.yaml.
	ClientSecretKey string `yaml:"client_secret_key,omitempty"`
	// TokenEndpointAuthMethod is how the confidential client authenticates
	// at the token and revocation endpoint: "client_secret_basic" (default)
	// or "client_secret_post". Only together with ClientSecretKey.
	TokenEndpointAuthMethod string `yaml:"token_endpoint_auth_method,omitempty"`
	// ExternalOrigin is for an upstream inside the gateway's own network
	// that names itself, as issuer, authorization endpoint and resource,
	// under another origin that only browsers in the LAN or VPN reach
	// (https://host[:port], nothing else). Browsers are sent there; the
	// gateway's own calls to that origin go to Upstream instead, with the
	// same path and query.
	ExternalOrigin string `yaml:"external_origin,omitempty"`
}

// Token endpoint authentication methods of a confidential upstream client.
const (
	UpstreamOAuthAuthBasic = "client_secret_basic"
	UpstreamOAuthAuthPost  = "client_secret_post"
)

// EffectiveTokenEndpointAuthMethod is the configured method, or the default
// for a confidential client.
func (o RouteUpstreamOAuth) EffectiveTokenEndpointAuthMethod() string {
	if o.TokenEndpointAuthMethod != "" {
		return o.TokenEndpointAuthMethod
	}
	return UpstreamOAuthAuthBasic
}

// UpstreamOAuthExternalOrigin returns the route's external origin, or ""
// if the route has none.
func (r Route) UpstreamOAuthExternalOrigin() string {
	if !r.UsesUpstreamOAuth() {
		return ""
	}
	return r.UpstreamOAuth.ExternalOrigin
}

// UpstreamOAuthClientSecretKey returns the route secrets key of the route's
// confidential upstream client, or "" if it has none.
func (r Route) UpstreamOAuthClientSecretKey() string {
	if !r.UsesUpstreamOAuth() {
		return ""
	}
	return r.UpstreamOAuth.ClientSecretKey
}

// URLOrigin is scheme, host and port of a URL in the form origins are
// compared in: scheme and host in lower case, the scheme's default port
// filled in.
type URLOrigin struct {
	Scheme string
	Host   string
	Port   string
}

// OriginOf returns the origin of u.
func OriginOf(u *url.URL) URLOrigin {
	origin := URLOrigin{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Hostname()), Port: u.Port()}
	if origin.Port == "" {
		switch origin.Scheme {
		case "https":
			origin.Port = "443"
		case "http":
			origin.Port = "80"
		}
	}
	return origin
}

// normalizeExternalOrigin validates upstream_oauth.external_origin and
// returns it as https://host[:port] without the default port.
func normalizeExternalOrigin(raw string, upstream *url.URL) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return "", errors.New("must be an origin like https://service.lan.example:8443")
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("must use https")
	}
	if parsed.User != nil {
		return "", errors.New("must not contain user info")
	}
	if parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("must be scheme, host and port only, without path, query or fragment")
	}
	origin := OriginOf(parsed)
	if origin == OriginOf(upstream) {
		return "", errors.New("must differ from the upstream's own origin; leave it out if the upstream names itself under the address the gateway reaches it at")
	}
	host := origin.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if origin.Port != "443" {
		host += ":" + origin.Port
	}
	return "https://" + host, nil
}

// UsesUpstreamOAuth reports whether the gateway authenticates to the
// route's upstream with the calling user's own OAuth token.
func (r Route) UsesUpstreamOAuth() bool {
	return r.Transport == "http" && r.UpstreamOAuth != nil && r.UpstreamOAuth.Enabled
}

type RouteDeployment struct {
	Type          string   `yaml:"type"`
	Managed       bool     `yaml:"managed"`
	Image         string   `yaml:"image"`
	ContainerName string   `yaml:"container_name"`
	InternalPort  int      `yaml:"internal_port"`
	Networks      []string `yaml:"networks,omitempty"`
	RestartPolicy string   `yaml:"restart_policy,omitempty"`
}

type RouteStdio struct {
	Command       string            `yaml:"command"`
	Args          []string          `yaml:"args,omitempty"`
	Env           map[string]string `yaml:"env,omitempty"`
	EnvSecretRefs map[string]string `yaml:"env_secret_refs,omitempty"`
	WorkingDir    string            `yaml:"working_dir,omitempty"`
}

type RouteOpenAPI struct {
	SpecPath       string            `yaml:"spec_path,omitempty"`
	SpecURL        string            `yaml:"spec_url,omitempty"`
	BaseURL        string            `yaml:"base_url"`
	Headers        map[string]string `yaml:"headers,omitempty"`
	TimeoutSeconds int               `yaml:"timeout_seconds,omitempty"`
}

type RouteAccess struct {
	Visibility    string   `yaml:"visibility"`
	Mode          string   `yaml:"mode"`
	AllowedUsers  []string `yaml:"allowed_users,omitempty"`
	AllowedGroups []string `yaml:"allowed_groups,omitempty"`
	DeniedUsers   []string `yaml:"denied_users,omitempty"`
	DeniedGroups  []string `yaml:"denied_groups,omitempty"`
}

// RouteSecretsConfig describes the file an external agent (for example the
// Infisical agent) writes the routes' upstream bearers to.
type RouteSecretsConfig struct {
	// File is the path of the file. Empty turns the feature off.
	File string
	// Reload is how often the file is checked for changes.
	Reload time.Duration
	// Hint tells admins where the value of a route's key is maintained,
	// for example a path in the secret manager. "{route_id}" and "{key}"
	// are replaced. It is only shown in the admin form.
	Hint string
	// Strict stops the gateway from falling back to the upstream bearer
	// stored in the auth store when the file has no value for a route.
	Strict bool
}

// SecretBrokerConfig describes an external secret broker that takes a
// route's upstream bearer from the admin form and writes it into the secret
// manager. The gateway then reads the value back from the route secrets file
// like every other route and never stores it itself.
type SecretBrokerConfig struct {
	// URL is the broker's endpoint for setting a route secret, for example
	// http://192.168.178.254:40081/api/route-secret. Empty turns it off.
	URL string
	// Token authenticates the gateway at the broker. It allows nothing but
	// setting route secrets.
	Token string
	// Timeout limits one call to the broker.
	Timeout time.Duration
	// Delay is shown to admins: how long it usually takes until the value
	// is in the route secrets file (agent polling plus file reload).
	Delay time.Duration
}

// Enabled reports whether a broker is configured.
func (c SecretBrokerConfig) Enabled() bool { return c.URL != "" }

// UpstreamBearerSecretKey returns the name under which the route secrets
// file holds this route's upstream bearer: upstream_bearer_key if set,
// otherwise the route id in upper case with every character outside A-Z
// and 0-9 replaced by '_' ("german-legal-mcp" becomes "GERMAN_LEGAL_MCP").
func (r Route) UpstreamBearerSecretKey() string {
	if key := strings.TrimSpace(r.UpstreamBearerKey); key != "" {
		return key
	}
	return deriveSecretKey(r.ID)
}

func deriveSecretKey(routeID string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(strings.TrimSpace(routeID)) {
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func validSecretKey(key string) bool {
	if key == "" {
		return false
	}
	for _, c := range key {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

type routesFile struct {
	Routes []Route `yaml:"routes"`
}

func Load() (*Config, error) {
	publicBaseURL, err := normalizePublicBaseURL(os.Getenv("MCP_GATEWAY_PUBLIC_BASE_URL"))
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		ListenAddr:          getEnvOrDefault("MCP_GATEWAY_LISTEN_ADDR", defaultListenAddr),
		PublicBaseURL:       publicBaseURL,
		RoutesPath:          getEnvOrDefault("MCP_GATEWAY_ROUTES_PATH", defaultRoutesPath),
		AccountPortalTitle:  getEnvOrDefault("MCP_GATEWAY_ACCOUNT_TITLE", defaultAccountPortalTitle),
		AllowSelfSignup:     getEnvOrDefault("MCP_GATEWAY_ALLOW_SELF_SIGNUP", "false") == "true",
		AccessLog:           getBoolEnv("MCP_GATEWAY_ACCESS_LOG", false),
		BootstrapEmail:      strings.TrimSpace(os.Getenv("MCP_GATEWAY_BOOTSTRAP_EMAIL")),
		BootstrapPassword:   os.Getenv("MCP_GATEWAY_BOOTSTRAP_PASSWORD"),
		AllowedEmails:       parseCSVEnv("MCP_GATEWAY_ALLOWED_EMAILS"),
		AllowedEmailDomains: parseCSVEnv("MCP_GATEWAY_ALLOWED_EMAIL_DOMAINS"),
		Auth: AuthConfig{
			StorePath:                  getEnvOrDefault("MCP_GATEWAY_AUTH_STORE_PATH", defaultAuthStorePath),
			AccessTokenTTL:             getDurationEnv("MCP_GATEWAY_ACCESS_TOKEN_TTL", defaultAccessTokenTTL),
			RefreshTokenTTL:            getDurationEnv("MCP_GATEWAY_REFRESH_TOKEN_TTL", defaultRefreshTokenTTL),
			RefreshTokenReuseGrace:     getDurationEnv("MCP_GATEWAY_REFRESH_TOKEN_REUSE_GRACE", defaultRefreshReuseGrace),
			AuthorizationCodeTTL:       getDurationEnv("MCP_GATEWAY_AUTHORIZATION_CODE_TTL", defaultAuthorizationTTL),
			SessionTTL:                 getDurationEnv("MCP_GATEWAY_SESSION_TTL", defaultSessionTTL),
			AdminSessionTTL:            getDurationEnv("MCP_GATEWAY_ADMIN_SESSION_TTL", defaultAdminSessionTTL),
			AdminReconfirmAfter:        getAdminReconfirmAfter(),
			AllowedRedirectOrigins:     parseCSVEnv("MCP_GATEWAY_ALLOWED_REDIRECT_ORIGINS"),
			AllowUnboundTokens:         getBoolEnv("MCP_GATEWAY_ALLOW_UNBOUND_TOKENS", false),
			AllowUnboundPersonalTokens: getBoolEnv("MCP_GATEWAY_ALLOW_UNBOUND_PERSONAL_TOKENS", true),
			LazyClientRegistration:     getEnvOrDefault("MCP_GATEWAY_LAZY_CLIENT_REGISTRATION", "allowlist"),
			RequireSecondFactor:        strings.ToLower(strings.TrimSpace(getEnvOrDefault("MCP_GATEWAY_REQUIRE_2FA", "off"))),
		},
		DockerManagement: DockerManagementConfig{
			Enabled:         getBoolEnv("MCP_GATEWAY_DOCKER_MANAGEMENT_ENABLED", false),
			Host:            getEnvOrDefault("MCP_GATEWAY_DOCKER_HOST", defaultDockerHost),
			DefaultNetworks: parseCSVEnv("MCP_GATEWAY_DOCKER_NETWORKS"),
			RestartPolicy:   getEnvOrDefault("MCP_GATEWAY_DOCKER_RESTART_POLICY", "unless-stopped"),
		},
		BuildManagement: BuildManagementConfig{
			Enabled:              getBoolEnv("MCP_GATEWAY_BUILD_ENABLED", false),
			WorkDir:              getEnvOrDefault("MCP_GATEWAY_BUILD_WORK_DIR", defaultBuildWorkDir),
			MaxArtifactBytes:     int64(getIntEnv("MCP_GATEWAY_BUILD_MAX_ARTIFACT_MB", defaultBuildMaxArtifactMB)) << 20,
			AllowedDownloadHosts: parseCSVEnv("MCP_GATEWAY_BUILD_ALLOWED_DOWNLOAD_HOSTS"),
			AllowAnyDownloadHost: getBoolEnv("MCP_GATEWAY_BUILD_ALLOW_ANY_DOWNLOAD_HOST", false),
			DefaultBaseImage:     getEnvOrDefault("MCP_GATEWAY_BUILD_DEFAULT_BASE_IMAGE", "debian:trixie-slim"),
			AllowedBaseImages:    parseCSVEnv("MCP_GATEWAY_BUILD_ALLOWED_BASE_IMAGES"),
		},
		StdioInstaller: StdioInstallerConfig{
			Enabled:              getBoolEnv("MCP_GATEWAY_STDIO_INSTALL_ENABLED", false),
			StoreDir:             getEnvOrDefault("MCP_GATEWAY_STDIO_STORE_DIR", defaultStdioStoreDir),
			MaxArtifactBytes:     int64(getIntEnv("MCP_GATEWAY_STDIO_MAX_ARTIFACT_MB", defaultBuildMaxArtifactMB)) << 20,
			AllowedDownloadHosts: parseCSVEnv("MCP_GATEWAY_STDIO_ALLOWED_DOWNLOAD_HOSTS"),
			AllowAnyDownloadHost: getBoolEnv("MCP_GATEWAY_STDIO_ALLOW_ANY_DOWNLOAD_HOST", false),
		},
		HealthCheck: HealthCheckConfig{
			Enabled:  getBoolEnv("MCP_GATEWAY_HEALTHCHECK_ENABLED", true),
			Interval: getDurationEnv("MCP_GATEWAY_HEALTHCHECK_INTERVAL", 5*time.Minute),
		},
		StdioSessions: StdioSessionConfig{
			IdleTimeout:        getDurationEnv("MCP_GATEWAY_STDIO_SESSION_IDLE_TIMEOUT", 30*time.Minute),
			MaxSessionsPerUser: getIntEnv("MCP_GATEWAY_STDIO_MAX_SESSIONS_PER_AGENT", 8),
			MaxSessionsRoute:   getIntEnv("MCP_GATEWAY_STDIO_MAX_SESSIONS_PER_ROUTE", 64),
		},
		OpenAPIStoreDir: getEnvOrDefault("MCP_GATEWAY_OPENAPI_STORE_DIR", defaultOpenAPIStoreDir),
		RouteSecrets: RouteSecretsConfig{
			File:   strings.TrimSpace(os.Getenv("MCP_GATEWAY_ROUTE_SECRETS_FILE")),
			Reload: getDurationEnv("MCP_GATEWAY_ROUTE_SECRETS_RELOAD", defaultRouteSecretsReload),
			Strict: getBoolEnv("MCP_GATEWAY_ROUTE_SECRETS_STRICT", false),
			Hint:   strings.TrimSpace(os.Getenv("MCP_GATEWAY_ROUTE_SECRETS_HINT")),
		},
		SecretBroker: SecretBrokerConfig{
			URL:     strings.TrimSpace(os.Getenv("MCP_GATEWAY_SECRET_BROKER_URL")),
			Token:   strings.TrimSpace(os.Getenv("MCP_GATEWAY_SECRET_BROKER_TOKEN")),
			Timeout: getDurationEnv("MCP_GATEWAY_SECRET_BROKER_TIMEOUT", 20*time.Second),
			Delay:   getDurationEnv("MCP_GATEWAY_SECRET_BROKER_DELAY", 5*time.Minute),
		},
	}
	if cfg.RouteSecrets.File != "" && !filepath.IsAbs(cfg.RouteSecrets.File) {
		return nil, fmt.Errorf("MCP_GATEWAY_ROUTE_SECRETS_FILE must be an absolute path")
	}
	if cfg.RouteSecrets.Reload < time.Second {
		return nil, fmt.Errorf("MCP_GATEWAY_ROUTE_SECRETS_RELOAD must be at least 1s")
	}
	if cfg.RouteSecrets.Strict && cfg.RouteSecrets.File == "" {
		return nil, fmt.Errorf("MCP_GATEWAY_ROUTE_SECRETS_STRICT needs MCP_GATEWAY_ROUTE_SECRETS_FILE")
	}
	if err := validateSecretBroker(cfg.SecretBroker, cfg.RouteSecrets); err != nil {
		return nil, err
	}
	if len(cfg.BuildManagement.AllowedDownloadHosts) == 0 {
		cfg.BuildManagement.AllowedDownloadHosts = []string{
			"github.com",
			"objects.githubusercontent.com",
			"github-releases.githubusercontent.com",
			"release-assets.githubusercontent.com",
		}
	}
	if len(cfg.BuildManagement.AllowedBaseImages) == 0 {
		cfg.BuildManagement.AllowedBaseImages = []string{strings.ToLower(cfg.BuildManagement.DefaultBaseImage)}
	}
	cfg.BuildManagement.AllowedDownloadHosts = normalizeStringList(cfg.BuildManagement.AllowedDownloadHosts, true)
	cfg.BuildManagement.DefaultBaseImage = strings.ToLower(strings.TrimSpace(cfg.BuildManagement.DefaultBaseImage))
	cfg.BuildManagement.AllowedBaseImages = normalizeStringList(cfg.BuildManagement.AllowedBaseImages, true)
	if len(cfg.StdioInstaller.AllowedDownloadHosts) == 0 {
		cfg.StdioInstaller.AllowedDownloadHosts = append([]string(nil), cfg.BuildManagement.AllowedDownloadHosts...)
	}
	cfg.StdioInstaller.AllowedDownloadHosts = normalizeStringList(cfg.StdioInstaller.AllowedDownloadHosts, true)
	cfg.StdioInstaller.StoreDir = filepath.Clean(strings.TrimSpace(cfg.StdioInstaller.StoreDir))
	if !filepath.IsAbs(cfg.StdioInstaller.StoreDir) {
		return nil, fmt.Errorf("MCP_GATEWAY_STDIO_STORE_DIR must be an absolute path")
	}

	// A typo here must not quietly switch the requirement off.
	switch cfg.Auth.RequireSecondFactor {
	case "off", "admins", "all":
	default:
		return nil, fmt.Errorf("MCP_GATEWAY_REQUIRE_2FA must be off, admins or all")
	}

	if (cfg.BootstrapEmail == "") != (cfg.BootstrapPassword == "") {
		return nil, fmt.Errorf("MCP_GATEWAY_BOOTSTRAP_EMAIL and MCP_GATEWAY_BOOTSTRAP_PASSWORD must either both be set or both be empty")
	}

	masterKey, err := parseMasterKey(strings.TrimSpace(os.Getenv("MCP_GATEWAY_AUTH_MASTER_KEY")))
	if err != nil {
		return nil, err
	}
	cfg.Auth.MasterKey = masterKey
	allowedRedirectOrigins, err := normalizeURLOrigins(cfg.Auth.AllowedRedirectOrigins)
	if err != nil {
		return nil, err
	}
	cfg.Auth.AllowedRedirectOrigins = allowedRedirectOrigins
	trustedProxies, err := parseProxyPrefixes(parseCSVEnv("MCP_GATEWAY_TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	cfg.Auth.TrustedProxies = trustedProxies
	cfg.Auth.ClientIPHeader = strings.TrimSpace(os.Getenv("MCP_GATEWAY_CLIENT_IP_HEADER"))

	routes, err := LoadRoutesFile(cfg.RoutesPath)
	if err != nil {
		return nil, err
	}
	cfg.Routes = routes

	return cfg, nil
}

func (r Route) PublicMCPPath() string {
	return path.Join(r.NormalizedPathPrefix, "mcp")
}

func (r Route) ProtectedResourceMetadataPath() string {
	return "/.well-known/oauth-protected-resource" + r.PublicMCPPath()
}

func (r Route) PublicInfoPath() string {
	return r.NormalizedPathPrefix
}

func (r Route) PublicDocsPath() string {
	return path.Join(r.NormalizedPathPrefix, "docs")
}

func (r Route) PublicOpenAPISpecPath() string {
	return path.Join(r.NormalizedPathPrefix, "openapi.json")
}

func (r Route) PublicOpenAPIToolPathPrefix() string {
	return path.Join(r.NormalizedPathPrefix, "openapi", "tools")
}

func (r Route) ResourceURL(publicBaseURL string) string {
	return strings.TrimRight(publicBaseURL, "/") + r.PublicMCPPath()
}

func (r Route) ScopeList() []string {
	if len(r.ScopesSupported) == 0 {
		return []string{"mcp"}
	}
	return r.ScopesSupported
}

func (r Route) HeaderTemplates() map[string]string {
	if len(r.ForwardHeaders) != 0 {
		return r.ForwardHeaders
	}
	return map[string]string{
		defaultAuthenticatedUserID: "{user_id}",
		defaultAuthenticatedEmail:  "{email}",
	}
}

func LoadRoutesFile(routesPath string) ([]Route, error) {
	routesPayload, err := os.ReadFile(routesPath)
	if err != nil {
		if os.IsNotExist(err) {
			if err := SaveRoutesFile(routesPath, []Route{}); err != nil {
				return nil, fmt.Errorf("failed to initialize empty routes config %q: %w", routesPath, err)
			}
			routesPayload = []byte("routes: []\n")
		} else if os.IsPermission(err) {
			return nil, fmt.Errorf("failed to read routes config %q: permission denied; ensure the mounted config directory is readable and writable by the gateway container: %w", routesPath, err)
		} else {
			return nil, fmt.Errorf("failed to read routes config %q: %w", routesPath, err)
		}
	}

	return ParseRoutesPayload(routesPayload)
}

func SaveRoutesFile(routesPath string, routes []Route) error {
	payload, err := MarshalRoutesPayload(routes)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(routesPath), 0o755); err != nil {
		return fmt.Errorf("failed to create routes config directory: %w", err)
	}

	tempPath := routesPath + ".tmp"
	// 0600 like the auth store: the routes file names upstreams and notes,
	// and only the gateway needs it. Chmod covers a leftover temp file,
	// whose mode WriteFile would keep.
	if err := os.WriteFile(tempPath, payload, 0o600); err != nil {
		return fmt.Errorf("failed to write routes config: %w", err)
	}
	if err := os.Chmod(tempPath, 0o600); err != nil {
		return fmt.Errorf("failed to set routes config permissions: %w", err)
	}
	if err := os.Rename(tempPath, routesPath); err != nil {
		return fmt.Errorf("failed to replace routes config: %w", err)
	}
	return nil
}

func ParseRoutesPayload(payload []byte) ([]Route, error) {
	var parsed routesFile
	if len(bytes.TrimSpace(payload)) != 0 {
		if err := yaml.Unmarshal(payload, &parsed); err != nil {
			return nil, fmt.Errorf("failed to parse routes config: %w", err)
		}
	}

	if parsed.Routes == nil {
		parsed.Routes = []Route{}
	}
	if err := ValidateRoutes(parsed.Routes); err != nil {
		return nil, err
	}
	return cloneRoutes(parsed.Routes), nil
}

func MarshalRoutesPayload(routes []Route) ([]byte, error) {
	cloned := cloneRoutes(routes)
	if err := ValidateRoutes(cloned); err != nil {
		return nil, err
	}

	payload, err := yaml.Marshal(routesFile{Routes: cloned})
	if err != nil {
		return nil, fmt.Errorf("failed to encode routes config: %w", err)
	}
	return payload, nil
}

func ValidateRoutes(routes []Route) error {
	seenIDs := make(map[string]struct{}, len(routes))
	seenPrefixes := make(map[string]struct{}, len(routes))
	for i := range routes {
		if err := NormalizeRoute(&routes[i]); err != nil {
			return err
		}
		if _, exists := seenIDs[routes[i].ID]; exists {
			return fmt.Errorf("duplicate route id %q", routes[i].ID)
		}
		if _, exists := seenPrefixes[routes[i].NormalizedPathPrefix]; exists {
			return fmt.Errorf("duplicate route path prefix %q", routes[i].NormalizedPathPrefix)
		}
		seenIDs[routes[i].ID] = struct{}{}
		seenPrefixes[routes[i].NormalizedPathPrefix] = struct{}{}
	}
	return nil
}

// ValidateRouteSecretKeys reports two routes that would read the same entry
// of the route secrets file: "a-b" and "a_b" both derive A_B, and one would
// silently send the other's bearer to its upstream. It only matters when a
// route secrets file is configured.
func ValidateRouteSecretKeys(routes []Route) error {
	seen := make(map[string]string, len(routes))
	for _, route := range routes {
		key := route.UpstreamBearerSecretKey()
		if other, exists := seen[key]; exists {
			return fmt.Errorf("routes %q and %q share the route secrets key %q; set upstream_bearer_key on one of them", other, route.ID, key)
		}
		seen[key] = route.ID
	}
	// A client secret under a key that is also some route's bearer key
	// would be sent to that route's upstream as bearer. Two routes may
	// share one client secret key: the same client at the same service.
	for _, route := range routes {
		key := route.UpstreamOAuthClientSecretKey()
		if key == "" {
			continue
		}
		if other, exists := seen[key]; exists {
			return fmt.Errorf("route %q upstream_oauth.client_secret_key %q is also the upstream bearer key of route %q; choose another name", route.ID, key, other)
		}
	}
	return nil
}

func NormalizeRoute(route *Route) error {
	return normalizeRoute(route)
}

func normalizeRoute(route *Route) error {
	route.ID = strings.TrimSpace(route.ID)
	if route.ID == "" {
		return fmt.Errorf("route id is required")
	}

	route.DisplayName = strings.TrimSpace(route.DisplayName)
	if route.DisplayName == "" {
		route.DisplayName = route.ID
	}

	route.UpstreamBearerKey = strings.TrimSpace(route.UpstreamBearerKey)
	if route.UpstreamBearerKey != "" && !validSecretKey(route.UpstreamBearerKey) {
		return fmt.Errorf("route %q upstream_bearer_key may only contain A-Z, 0-9 and '_'", route.ID)
	}

	route.Transport = strings.ToLower(strings.TrimSpace(route.Transport))
	if route.Transport == "" {
		if route.Stdio != nil {
			route.Transport = "stdio"
		} else if route.OpenAPI != nil {
			route.Transport = "openapi"
		} else {
			route.Transport = "http"
		}
	}
	if route.Transport != "http" && route.Transport != "stdio" && route.Transport != "openapi" {
		return fmt.Errorf("route %q transport must be http, stdio or openapi", route.ID)
	}
	route.OpenAPISessionMode = strings.ToLower(strings.TrimSpace(route.OpenAPISessionMode))
	switch route.OpenAPISessionMode {
	case "", OpenAPISessionPooled, OpenAPISessionPerRequest:
	default:
		return fmt.Errorf("route %q openapi_session_mode must be %s or %s", route.ID, OpenAPISessionPooled, OpenAPISessionPerRequest)
	}

	pathPrefix := strings.TrimSpace(route.PathPrefix)
	if pathPrefix == "" {
		pathPrefix = "/" + route.ID
	}
	if !strings.HasPrefix(pathPrefix, "/") {
		pathPrefix = "/" + pathPrefix
	}
	if len(pathPrefix) > 1 {
		pathPrefix = strings.TrimRight(pathPrefix, "/")
	}
	if pathPrefix == "/" {
		return fmt.Errorf("route %q path prefix must not be /", route.ID)
	}
	if err := validateReservedPathPrefix(pathPrefix); err != nil {
		return fmt.Errorf("route %q path prefix is invalid: %w", route.ID, err)
	}
	route.NormalizedPathPrefix = pathPrefix

	upstreamPath := strings.TrimSpace(route.UpstreamMCPPath)
	if upstreamPath == "" {
		upstreamPath = "/mcp"
	}
	if !strings.HasPrefix(upstreamPath, "/") {
		upstreamPath = "/" + upstreamPath
	}
	route.NormalizedUpstreamPath = path.Clean(upstreamPath)
	if route.NormalizedUpstreamPath == "." {
		route.NormalizedUpstreamPath = "/"
	}

	switch route.Transport {
	case "http":
		upstreamURL, err := url.Parse(strings.TrimSpace(route.Upstream))
		if err != nil || upstreamURL.Scheme == "" || upstreamURL.Host == "" {
			return fmt.Errorf("route %q has invalid upstream URL", route.ID)
		}
		route.Upstream = upstreamURL.String()
		route.Stdio = nil
		route.OpenAPI = nil
	case "stdio":
		route.Upstream = strings.TrimSpace(route.Upstream)
		if route.Stdio == nil {
			return fmt.Errorf("route %q stdio config is required", route.ID)
		}
		stdio, err := normalizeRouteStdio(*route.Stdio)
		if err != nil {
			return fmt.Errorf("route %q stdio config is invalid: %w", route.ID, err)
		}
		route.Stdio = &stdio
		route.OpenAPI = nil
	case "openapi":
		route.Upstream = strings.TrimSpace(route.Upstream)
		route.Stdio = nil
		if route.OpenAPI == nil {
			return fmt.Errorf("route %q openapi config is required", route.ID)
		}
		openapi, err := normalizeRouteOpenAPI(*route.OpenAPI)
		if err != nil {
			return fmt.Errorf("route %q openapi config is invalid: %w", route.ID, err)
		}
		route.OpenAPI = &openapi
		if route.Upstream == "" {
			route.Upstream = openapi.BaseURL
		}
	}

	if route.UpstreamOAuth != nil {
		oauth := *route.UpstreamOAuth
		oauth.Scope = strings.Join(strings.Fields(oauth.Scope), " ")
		oauth.ClientID = strings.TrimSpace(oauth.ClientID)
		oauth.ClientSecretKey = strings.TrimSpace(oauth.ClientSecretKey)
		oauth.TokenEndpointAuthMethod = strings.TrimSpace(oauth.TokenEndpointAuthMethod)
		oauth.ExternalOrigin = strings.TrimSpace(oauth.ExternalOrigin)
		switch {
		case oauth == RouteUpstreamOAuth{}:
			route.UpstreamOAuth = nil
		case oauth.Enabled && route.Transport != "http":
			return fmt.Errorf("route %q upstream_oauth is only available for http routes", route.ID)
		case oauth.Enabled && route.PassAuthorization:
			return fmt.Errorf("route %q cannot combine upstream_oauth with pass_authorization_header", route.ID)
		default:
			route.UpstreamOAuth = &oauth
		}
	}
	if oauth := route.UpstreamOAuth; oauth != nil {
		if oauth.ClientSecretKey != "" {
			if !validSecretKey(oauth.ClientSecretKey) {
				return fmt.Errorf("route %q upstream_oauth.client_secret_key may only contain A-Z, 0-9 and '_'", route.ID)
			}
			if oauth.ClientID == "" {
				return fmt.Errorf("route %q upstream_oauth.client_secret_key needs upstream_oauth.client_id", route.ID)
			}
		}
		switch oauth.TokenEndpointAuthMethod {
		case "":
		case UpstreamOAuthAuthBasic, UpstreamOAuthAuthPost:
			if oauth.ClientSecretKey == "" {
				return fmt.Errorf("route %q upstream_oauth.token_endpoint_auth_method needs upstream_oauth.client_secret_key", route.ID)
			}
		default:
			return fmt.Errorf("route %q upstream_oauth.token_endpoint_auth_method must be %s or %s", route.ID, UpstreamOAuthAuthBasic, UpstreamOAuthAuthPost)
		}
		if oauth.ExternalOrigin != "" {
			if !oauth.Enabled {
				return fmt.Errorf("route %q upstream_oauth.external_origin needs upstream_oauth.enabled", route.ID)
			}
			upstreamURL, err := url.Parse(route.Upstream)
			if err != nil {
				return fmt.Errorf("route %q has invalid upstream URL", route.ID)
			}
			// The gateway reaches the external origin's paths at the
			// upstream under the very same paths.
			if strings.Trim(upstreamURL.Path, "/") != "" || upstreamURL.RawQuery != "" {
				return fmt.Errorf("route %q cannot combine upstream_oauth.external_origin with a base path or query in upstream", route.ID)
			}
			origin, err := normalizeExternalOrigin(oauth.ExternalOrigin, upstreamURL)
			if err != nil {
				return fmt.Errorf("route %q upstream_oauth.external_origin %s", route.ID, err)
			}
			oauth.ExternalOrigin = origin
		}
	}

	if route.ResourceDocumentation != "" {
		docURL, err := url.Parse(strings.TrimSpace(route.ResourceDocumentation))
		if err != nil || docURL.Scheme == "" || docURL.Host == "" {
			return fmt.Errorf("route %q has invalid resource_documentation URL", route.ID)
		}
		route.ResourceDocumentation = docURL.String()
	}

	forwardHeaders := make(map[string]string, len(route.ForwardHeaders))
	for key, value := range route.ForwardHeaders {
		headerName := strings.TrimSpace(key)
		if headerName == "" {
			return fmt.Errorf("route %q has an empty forward header name", route.ID)
		}
		forwardHeaders[headerName] = strings.TrimSpace(value)
	}
	route.ForwardHeaders = forwardHeaders

	upstreamEnvironment := make(map[string]string, len(route.UpstreamEnvironment))
	for key, value := range route.UpstreamEnvironment {
		envName := strings.TrimSpace(key)
		if envName == "" {
			return fmt.Errorf("route %q has an empty upstream environment key", route.ID)
		}
		upstreamEnvironment[envName] = strings.TrimSpace(value)
	}
	route.UpstreamEnvironment = upstreamEnvironment
	route.Access = normalizeRouteAccess(route.Access)
	if route.Access.Visibility != "public" && route.Access.Visibility != "private" {
		return fmt.Errorf("route %q access visibility must be public or private", route.ID)
	}
	switch route.Access.Mode {
	case "public", "restricted", "admin":
	default:
		return fmt.Errorf("route %q access mode must be public, restricted or admin", route.ID)
	}
	if route.Deployment != nil {
		deployment, err := normalizeRouteDeployment(*route.Deployment)
		if err != nil {
			return fmt.Errorf("route %q deployment is invalid: %w", route.ID, err)
		}
		route.Deployment = &deployment
	}
	route.Notes = strings.TrimSpace(route.Notes)

	return nil
}

func normalizeRouteAccess(access RouteAccess) RouteAccess {
	visibility := strings.ToLower(strings.TrimSpace(access.Visibility))
	if visibility == "" {
		visibility = "public"
	}
	mode := strings.ToLower(strings.TrimSpace(access.Mode))
	if mode == "" {
		mode = "public"
	}

	return RouteAccess{
		Visibility:    visibility,
		Mode:          mode,
		AllowedUsers:  normalizeStringList(access.AllowedUsers, true),
		AllowedGroups: normalizeStringList(access.AllowedGroups, false),
		DeniedUsers:   normalizeStringList(access.DeniedUsers, true),
		DeniedGroups:  normalizeStringList(access.DeniedGroups, false),
	}
}

func (a RouteAccess) IsPrivate() bool {
	return strings.EqualFold(strings.TrimSpace(a.Visibility), "private")
}

func (a RouteAccess) EffectiveMode() string {
	mode := strings.ToLower(strings.TrimSpace(a.Mode))
	if mode == "" {
		return "public"
	}
	return mode
}

func normalizeRouteDeployment(deployment RouteDeployment) (RouteDeployment, error) {
	deployment.Type = strings.ToLower(strings.TrimSpace(deployment.Type))
	if deployment.Type == "" {
		deployment.Type = "docker"
	}
	if deployment.Type != "docker" {
		return RouteDeployment{}, fmt.Errorf("type must be docker")
	}
	deployment.Image = strings.TrimSpace(deployment.Image)
	deployment.ContainerName = strings.TrimSpace(deployment.ContainerName)
	deployment.Networks = normalizeStringList(deployment.Networks, false)
	deployment.RestartPolicy = strings.TrimSpace(deployment.RestartPolicy)
	if deployment.Managed {
		if deployment.Image == "" {
			return RouteDeployment{}, fmt.Errorf("image is required")
		}
		if deployment.ContainerName == "" {
			return RouteDeployment{}, fmt.Errorf("container_name is required")
		}
		if deployment.InternalPort <= 0 || deployment.InternalPort > 65535 {
			return RouteDeployment{}, fmt.Errorf("internal_port must be between 1 and 65535")
		}
	}
	return deployment, nil
}

func normalizeRouteStdio(stdio RouteStdio) (RouteStdio, error) {
	stdio.Command = strings.TrimSpace(stdio.Command)
	if stdio.Command == "" {
		return RouteStdio{}, fmt.Errorf("command is required")
	}
	stdio.WorkingDir = strings.TrimSpace(stdio.WorkingDir)
	if stdio.WorkingDir != "" && !filepath.IsAbs(stdio.WorkingDir) {
		return RouteStdio{}, fmt.Errorf("working_dir must be an absolute path")
	}

	args := make([]string, 0, len(stdio.Args))
	for _, raw := range stdio.Args {
		arg := strings.TrimSpace(raw)
		if arg != "" {
			args = append(args, arg)
		}
	}
	stdio.Args = args

	env := make(map[string]string, len(stdio.Env))
	for key, value := range stdio.Env {
		envName := strings.TrimSpace(key)
		if envName == "" {
			return RouteStdio{}, fmt.Errorf("env contains an empty key")
		}
		env[envName] = strings.TrimSpace(value)
	}
	if len(env) == 0 {
		env = nil
	}
	stdio.Env = env
	refs := make(map[string]string, len(stdio.EnvSecretRefs))
	for key, value := range stdio.EnvSecretRefs {
		envName := strings.TrimSpace(key)
		if envName == "" {
			return RouteStdio{}, fmt.Errorf("env_secret_refs contains an empty key")
		}
		ref := strings.TrimSpace(value)
		if ref == "" {
			return RouteStdio{}, fmt.Errorf("env_secret_refs contains an empty ref for %q", envName)
		}
		refs[envName] = ref
	}
	if len(refs) == 0 {
		refs = nil
	}
	stdio.EnvSecretRefs = refs
	return stdio, nil
}

func normalizeRouteOpenAPI(openapi RouteOpenAPI) (RouteOpenAPI, error) {
	openapi.SpecPath = strings.TrimSpace(openapi.SpecPath)
	openapi.SpecURL = strings.TrimSpace(openapi.SpecURL)
	if openapi.SpecPath == "" && openapi.SpecURL == "" {
		return RouteOpenAPI{}, fmt.Errorf("spec_path or spec_url is required")
	}
	if openapi.SpecPath != "" && !filepath.IsAbs(openapi.SpecPath) {
		return RouteOpenAPI{}, fmt.Errorf("spec_path must be an absolute path")
	}
	if openapi.SpecURL != "" {
		specURL, err := url.Parse(openapi.SpecURL)
		if err != nil || specURL.Scheme == "" || specURL.Host == "" {
			return RouteOpenAPI{}, fmt.Errorf("spec_url must be an absolute URL")
		}
		if specURL.Scheme != "https" && specURL.Scheme != "http" {
			return RouteOpenAPI{}, fmt.Errorf("spec_url must use http or https")
		}
		openapi.SpecURL = specURL.String()
	}

	baseURL, err := url.Parse(strings.TrimSpace(openapi.BaseURL))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" {
		return RouteOpenAPI{}, fmt.Errorf("base_url must be an absolute URL")
	}
	if baseURL.Scheme != "https" && baseURL.Scheme != "http" {
		return RouteOpenAPI{}, fmt.Errorf("base_url must use http or https")
	}
	baseURL.RawQuery = ""
	baseURL.Fragment = ""
	openapi.BaseURL = strings.TrimRight(baseURL.String(), "/")

	headers := make(map[string]string, len(openapi.Headers))
	for key, value := range openapi.Headers {
		headerName := strings.TrimSpace(key)
		if headerName == "" {
			return RouteOpenAPI{}, fmt.Errorf("headers contains an empty key")
		}
		headers[headerName] = strings.TrimSpace(value)
	}
	if len(headers) == 0 {
		headers = nil
	}
	openapi.Headers = headers
	if openapi.TimeoutSeconds <= 0 {
		openapi.TimeoutSeconds = 30
	}
	if openapi.TimeoutSeconds > 300 {
		return RouteOpenAPI{}, fmt.Errorf("timeout_seconds must be <= 300")
	}
	return openapi, nil
}

func normalizeStringList(values []string, lower bool) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if lower {
			value = strings.ToLower(value)
		}
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneRoutes(routes []Route) []Route {
	if len(routes) == 0 {
		return []Route{}
	}

	cloned := make([]Route, len(routes))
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
		cloned[i].Access = cloneRouteAccess(routes[i].Access)
		if routes[i].Deployment != nil {
			deployment := cloneRouteDeployment(*routes[i].Deployment)
			cloned[i].Deployment = &deployment
		}
		if routes[i].Stdio != nil {
			stdio := cloneRouteStdio(*routes[i].Stdio)
			cloned[i].Stdio = &stdio
		}
		if routes[i].OpenAPI != nil {
			openapi := cloneRouteOpenAPI(*routes[i].OpenAPI)
			cloned[i].OpenAPI = &openapi
		}
		if routes[i].UpstreamOAuth != nil {
			oauth := *routes[i].UpstreamOAuth
			cloned[i].UpstreamOAuth = &oauth
		}
	}
	return cloned
}

func cloneRouteAccess(access RouteAccess) RouteAccess {
	return RouteAccess{
		Visibility:    access.Visibility,
		Mode:          access.Mode,
		AllowedUsers:  append([]string(nil), access.AllowedUsers...),
		AllowedGroups: append([]string(nil), access.AllowedGroups...),
		DeniedUsers:   append([]string(nil), access.DeniedUsers...),
		DeniedGroups:  append([]string(nil), access.DeniedGroups...),
	}
}

func cloneRouteDeployment(deployment RouteDeployment) RouteDeployment {
	return RouteDeployment{
		Type:          deployment.Type,
		Managed:       deployment.Managed,
		Image:         deployment.Image,
		ContainerName: deployment.ContainerName,
		InternalPort:  deployment.InternalPort,
		Networks:      append([]string(nil), deployment.Networks...),
		RestartPolicy: deployment.RestartPolicy,
	}
}

func cloneRouteStdio(stdio RouteStdio) RouteStdio {
	cloned := RouteStdio{
		Command:    stdio.Command,
		Args:       append([]string(nil), stdio.Args...),
		WorkingDir: stdio.WorkingDir,
	}
	if stdio.Env != nil {
		cloned.Env = make(map[string]string, len(stdio.Env))
		for key, value := range stdio.Env {
			cloned.Env[key] = value
		}
	}
	if stdio.EnvSecretRefs != nil {
		cloned.EnvSecretRefs = make(map[string]string, len(stdio.EnvSecretRefs))
		for key, value := range stdio.EnvSecretRefs {
			cloned.EnvSecretRefs[key] = value
		}
	}
	return cloned
}

func cloneRouteOpenAPI(openapi RouteOpenAPI) RouteOpenAPI {
	cloned := RouteOpenAPI{
		SpecPath:       openapi.SpecPath,
		SpecURL:        openapi.SpecURL,
		BaseURL:        openapi.BaseURL,
		TimeoutSeconds: openapi.TimeoutSeconds,
	}
	if openapi.Headers != nil {
		cloned.Headers = make(map[string]string, len(openapi.Headers))
		for key, value := range openapi.Headers {
			cloned.Headers[key] = value
		}
	}
	return cloned
}

// parseProxyPrefixes reads addresses or CIDR ranges of trusted reverse
// proxies.
func parseProxyPrefixes(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("MCP_GATEWAY_TRUSTED_PROXIES entry %q is neither an IP address nor a CIDR range", value)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func parseMasterKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, fmt.Errorf("MCP_GATEWAY_AUTH_MASTER_KEY must be set")
	}

	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}

	return nil, fmt.Errorf("MCP_GATEWAY_AUTH_MASTER_KEY must decode to exactly 32 bytes (base64, base64url, or hex)")
}

func validateReservedPathPrefix(prefix string) error {
	reserved := []string{
		"/.well-known",
		"/admin",
		"/account",
		"/authorize",
		"/docs",
		"/healthz",
		"/register",
		"/token",
	}
	for _, candidate := range reserved {
		if prefix == candidate || strings.HasPrefix(prefix, candidate+"/") {
			return fmt.Errorf("%q conflicts with a reserved gateway path", prefix)
		}
	}
	return nil
}

func normalizePublicBaseURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("MCP_GATEWAY_PUBLIC_BASE_URL must be set")
	}

	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("MCP_GATEWAY_PUBLIC_BASE_URL is invalid: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("MCP_GATEWAY_PUBLIC_BASE_URL must include scheme and host")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("MCP_GATEWAY_PUBLIC_BASE_URL must use http or https")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("MCP_GATEWAY_PUBLIC_BASE_URL must not include a path")
	}

	return strings.TrimRight(value, "/"), nil
}

func normalizeURLOrigins(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil {
			return nil, fmt.Errorf("redirect origin %q is invalid: %w", value, err)
		}
		if parsed.Scheme == "" || parsed.Host == "" {
			return nil, fmt.Errorf("redirect origin %q must include scheme and host", value)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("redirect origin %q must use http or https", value)
		}
		parsed.Path = ""
		parsed.RawQuery = ""
		parsed.Fragment = ""
		origin := strings.TrimRight(parsed.String(), "/")
		if seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	return out, nil
}

func getEnvOrDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func validateSecretBroker(broker SecretBrokerConfig, routeSecrets RouteSecretsConfig) error {
	if broker.URL == "" {
		if broker.Token != "" {
			return fmt.Errorf("MCP_GATEWAY_SECRET_BROKER_TOKEN is set but MCP_GATEWAY_SECRET_BROKER_URL is empty")
		}
		return nil
	}
	parsed, err := url.Parse(broker.URL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("MCP_GATEWAY_SECRET_BROKER_URL must be an absolute http(s) URL without credentials")
	}
	if broker.Token == "" {
		return fmt.Errorf("MCP_GATEWAY_SECRET_BROKER_URL needs MCP_GATEWAY_SECRET_BROKER_TOKEN")
	}
	if routeSecrets.File == "" {
		// Without the file the gateway would never see the value it handed over.
		return fmt.Errorf("MCP_GATEWAY_SECRET_BROKER_URL needs MCP_GATEWAY_ROUTE_SECRETS_FILE")
	}
	if broker.Timeout < time.Second {
		return fmt.Errorf("MCP_GATEWAY_SECRET_BROKER_TIMEOUT must be at least 1s")
	}
	return nil
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}

	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}

	return parsed
}

// getAdminReconfirmAfter reads MCP_GATEWAY_ADMIN_RECONFIRM_AFTER. "off"
// or "0" turns the renewed second-factor check of the admin area off.
func getAdminReconfirmAfter() time.Duration {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MCP_GATEWAY_ADMIN_RECONFIRM_AFTER"))) {
	case "off", "0":
		return 0
	}
	return getDurationEnv("MCP_GATEWAY_ADMIN_RECONFIRM_AFTER", defaultAdminReconfirmAfter)
}

func getBoolEnv(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return fallback
	}
	return raw == "1" || raw == "true" || raw == "yes" || raw == "on"
}

func getIntEnv(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	var parsed int
	if _, err := fmt.Sscanf(raw, "%d", &parsed); err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func parseCSVEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}

	parts := strings.Split(raw, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value != "" {
			values = append(values, strings.ToLower(value))
		}
	}

	return values
}
