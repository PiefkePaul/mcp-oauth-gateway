package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/webui"
)

const (
	sessionCookieName = "mcp_gateway_session"
	csrfCookieName    = "mcp_gateway_csrf"

	// Limits for dynamic client registration, which is open to anyone.
	maxClientMetadataBytes  = 64 << 10
	maxRegisteredClients    = 2000
	maxClientRedirectURIs   = 10
	maxClientMetadataLength = 2048
	// All metadata of one client together. The store is rewritten as a
	// whole on every change, so this times maxRegisteredClients bounds how
	// large anonymous registrations can make it (about 16 MiB).
	maxClientMetadataTotalBytes = 8 << 10
	// Clients that never obtained a token may be dropped after this time
	// to make room for new registrations.
	unusedClientGracePeriod = time.Hour
	// rotatedRefreshTokenRetention is how long an exchanged refresh token is
	// remembered so that a later reuse can be detected.
	rotatedRefreshTokenRetention = 7 * 24 * time.Hour
)

var (
	ErrNotAuthenticated = errors.New("not authenticated")
	ErrInvalidToken     = errors.New("invalid token")
	ErrTokenExpired     = errors.New("token expired")
	ErrInvalidClient    = errors.New("invalid client")
	ErrInvalidGrant     = errors.New("invalid grant")
	// ErrTooManyClients means the client registry is full for now.
	ErrTooManyClients = errors.New("too many registered clients; try again later")
)

type Config struct {
	StorePath       string
	MasterKey       []byte
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	// RefreshTokenReuseGrace keeps a rotated refresh token usable for a short
	// time so clients that share one login across processes (e.g. several
	// terminals) can refresh concurrently. Zero disables the grace period.
	RefreshTokenReuseGrace time.Duration
	AuthorizationCodeTTL   time.Duration
	SessionTTL             time.Duration
	// AdminSessionTTL caps how long a browser session of an admin lasts.
	// Zero, or a value above SessionTTL, means SessionTTL.
	AdminSessionTTL time.Duration
	// AdminReconfirmAfter is how old the last second-factor check of a
	// session may be before the admin area asks for a new one. It only
	// concerns accounts that have a second factor. Zero turns it off.
	AdminReconfirmAfter    time.Duration
	PublicBaseURL          string
	PortalTitle            string
	AllowSelfSignup        bool
	BootstrapEmail         string
	BootstrapPassword      string
	AllowedEmails          []string
	AllowedEmailDomains    []string
	AllowedRedirectOrigins []string
	// AllowUnboundTokens restores the old behaviour in which an OAuth token
	// may be issued without a resource, or for the gateway as a whole, and
	// is then valid on every route. Off, each OAuth token is bound to the
	// one MCP resource it was requested for (RFC 8707).
	AllowUnboundTokens bool
	// RequireBoundPersonalTokens refuses personal tokens that carry no route
	// list. Off, such tokens from before route-bound personal tokens stay
	// valid on every route. New tokens always carry a route list.
	RequireBoundPersonalTokens bool
	// LazyClientRegistration controls whether an unknown client_id in an
	// authorization request is registered on the fly: "off", "allowlist"
	// (only for redirect URIs under AllowedRedirectOrigins, the default) or
	// "open" (any valid redirect URI, the old behaviour).
	LazyClientRegistration string
	// RequireSecondFactor says who must have a second factor to sign in in
	// the browser: "off" (nobody, the default), "admins" or "all". Anyone
	// may set one up regardless. An account that must have one and has none
	// sets it up at login, before it gets a session.
	RequireSecondFactor string
	// TrustedProxies are the peers whose forwarding headers are believed
	// when working out a client address for throttling. Empty means
	// loopback and private networks.
	TrustedProxies []netip.Prefix
	// ClientIPHeader optionally names a header set by a trusted proxy that
	// carries the client address, e.g. CF-Connecting-IP.
	ClientIPHeader string
}

type Manager struct {
	cfg     Config
	limiter *attemptLimiter
	// loginLocks lets one password check per account run at a time, so the
	// throttle counts every attempt before the next one is looked at.
	loginLocks keyedLocks

	mu                    sync.Mutex
	data                  *storeData
	resourceAccessChecker ResourceAccessChecker
	resourceLister        ResourceLister
	changeListener        func()
	accountConnections    AccountConnectionsLister
	// pendingLogins and enrollments are short-lived and kept in memory
	// only: a restart makes the user start the login or the setup again.
	pendingLogins map[string]*pendingLogin
	enrollments   map[string]*pendingEnrollment
	// ceremonies are running passkey ceremonies, also only in memory.
	ceremonies map[string]*passkeyCeremony
}

// AccountConnection is one service with upstream OAuth on the account page:
// an MCP server at which the user signs in with an account of their own.
type AccountConnection struct {
	DisplayName string
	Host        string
	Connected   bool
	ConnectedAt string
	Account     string
	// ManageURL is the page where the user connects, signs in again or
	// disconnects.
	ManageURL string
}

// AccountConnectionsLister returns the services with upstream OAuth that
// identity may use.
type AccountConnectionsLister func(identity *Identity) []AccountConnection

// SetAccountConnectionsLister sets where the account page gets its
// "Verbundene Dienste" section from. Without it the section is left out.
func (m *Manager) SetAccountConnectionsLister(lister AccountConnectionsLister) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.accountConnections = lister
}

type Identity struct {
	UserID     string
	Email      string
	IsAdmin    bool
	GroupIDs   []string
	GroupNames []string

	// Credential describes how the request authenticated. It distinguishes
	// several agents of the same user, e.g. two machines logged in
	// separately, so their MCP sessions can be kept apart.
	CredentialKind string // CredentialOAuth, CredentialPersonalToken or CredentialWebSession
	CredentialID   string // OAuth grant ID or personal token ID
	ClientID       string // OAuth client ID, if any
	DeviceID       string // OAuth device (user, client, resource), if any
}

const (
	CredentialOAuth         = "oauth"
	CredentialPersonalToken = "pat"
	CredentialWebSession    = "web"
)

// OwnerKey identifies the agent behind a request: the user plus the
// credential it used. All processes that share one OAuth login (one grant)
// or one personal token map to the same key.
func (i *Identity) OwnerKey() string {
	if i == nil {
		return ""
	}
	user := "user:" + i.UserID
	if i.UserID == "" {
		user = "email:" + strings.ToLower(strings.TrimSpace(i.Email))
	}
	if i.CredentialKind == "" {
		return user
	}
	return user + "|" + i.CredentialKind + ":" + i.CredentialID
}

type ResourceAccessChecker func(identity *Identity, resource string) error

// ResourceOption is one MCP server a user may request a token for.
type ResourceOption struct {
	URL  string
	Name string
}

// ResourceLister returns the MCP servers identity may use. It feeds the
// choice on the consent page for clients that do not name a resource.
type ResourceLister func(identity *Identity) []ResourceOption

type contextKey string

const identityContextKey contextKey = "mcp_gateway_identity"

type storeData struct {
	Users          map[string]*userRecord          `json:"users"`
	Groups         map[string]*groupRecord         `json:"groups"`
	EmailIndex     map[string]string               `json:"email_index"`
	Sessions       map[string]*sessionRecord       `json:"sessions"`
	Clients        map[string]*clientRecord        `json:"clients"`
	AuthCodes      map[string]*authCodeRecord      `json:"auth_codes"`
	AccessTokens   map[string]*accessTokenRecord   `json:"access_tokens"`
	RefreshTokens  map[string]*refreshTokenRecord  `json:"refresh_tokens"`
	PersonalTokens map[string]*personalTokenRecord `json:"personal_tokens,omitempty"`
	RouteSecrets   map[string]*routeSecretRecord   `json:"route_secrets,omitempty"`
}

type encryptedStoreFile struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type userRecord struct {
	ID           string   `json:"id"`
	Email        string   `json:"email"`
	PasswordHash string   `json:"password_hash"`
	IsAdmin      bool     `json:"is_admin"`
	GroupIDs     []string `json:"group_ids,omitempty"`
	CreatedAt    int64    `json:"created_at"`
	UpdatedAt    int64    `json:"updated_at"`
	// TOTPSecret is the base32 secret shared with the authenticator app.
	// The app needs the secret itself, so it cannot be stored as a hash; it
	// is protected by the store's encryption.
	TOTPSecret    string `json:"totp_secret,omitempty"`
	TOTPEnabledAt int64  `json:"totp_enabled_at,omitempty"`
	// TOTPLastStep is the time step of the last accepted code. Codes of
	// that step or older are refused, so a code works once.
	TOTPLastStep       int64    `json:"totp_last_step,omitempty"`
	RecoveryCodeHashes []string `json:"recovery_code_hashes,omitempty"`
	// Wrong second-factor codes are counted on the account itself, in the
	// store. Unlike the in-memory login throttle this count cannot be
	// pushed out by a flood of other keys and survives a restart.
	SecondFactorFailures     int   `json:"second_factor_failures,omitempty"`
	SecondFactorWindowStart  int64 `json:"second_factor_window_start,omitempty"`
	SecondFactorBlockedUntil int64 `json:"second_factor_blocked_until,omitempty"`
	// Passkeys are the user's WebAuthn credentials, a second factor next
	// to or instead of the authenticator app. WebAuthnHandle is the random
	// user handle the authenticators know the account by.
	Passkeys       []*passkeyRecord `json:"passkeys,omitempty"`
	WebAuthnHandle string           `json:"webauthn_handle,omitempty"`
}

// hasSecondFactor reports whether the account has any second factor: an
// authenticator app or at least one passkey.
func (u *userRecord) hasSecondFactor() bool {
	return u.TOTPSecret != "" || len(u.Passkeys) > 0
}

type groupRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

type sessionRecord struct {
	// Token is only read from stores written before tokens were kept as
	// hashes; load moves such entries to their hash and empties it.
	Token     string `json:"token,omitempty"`
	UserID    string `json:"user_id"`
	ExpiresAt int64  `json:"expires_at"`
	// CreatedAt is when the session started. Sessions from before this
	// field have zero here.
	CreatedAt int64 `json:"created_at,omitempty"`
	// SecondFactorAt is when this session last passed a second-factor
	// check, zero if never.
	SecondFactorAt int64 `json:"second_factor_at,omitempty"`
}

type clientRecord struct {
	ID                         string   `json:"id"`
	Secret                     string   `json:"secret,omitempty"`
	AdoptSecretOnTokenExchange bool     `json:"adopt_secret_on_token_exchange,omitempty"`
	RegistrationAccessToken    string   `json:"registration_access_token,omitempty"`
	Name                       string   `json:"name"`
	RedirectURIs               []string `json:"redirect_uris"`
	GrantTypes                 []string `json:"grant_types"`
	ResponseTypes              []string `json:"response_types"`
	TokenEndpointAuthMethod    string   `json:"token_endpoint_auth_method"`
	Scope                      string   `json:"scope,omitempty"`
	ClientURI                  string   `json:"client_uri,omitempty"`
	LogoURI                    string   `json:"logo_uri,omitempty"`
	TOSURI                     string   `json:"tos_uri,omitempty"`
	PolicyURI                  string   `json:"policy_uri,omitempty"`
	JwksURI                    string   `json:"jwks_uri,omitempty"`
	Contacts                   []string `json:"contacts,omitempty"`
	SoftwareID                 string   `json:"software_id,omitempty"`
	SoftwareVersion            string   `json:"software_version,omitempty"`
	CreatedAt                  int64    `json:"created_at"`
	UpdatedAt                  int64    `json:"updated_at,omitempty"`
}

type clientMetadataRequest struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
	ClientURI               string   `json:"client_uri"`
	LogoURI                 string   `json:"logo_uri"`
	TOSURI                  string   `json:"tos_uri"`
	PolicyURI               string   `json:"policy_uri"`
	JwksURI                 string   `json:"jwks_uri"`
	Contacts                []string `json:"contacts"`
	SoftwareID              string   `json:"software_id"`
	SoftwareVersion         string   `json:"software_version"`
}

type authCodeRecord struct {
	// Code: see sessionRecord.Token.
	Code                string `json:"code,omitempty"`
	ClientID            string `json:"client_id"`
	UserID              string `json:"user_id"`
	RedirectURI         string `json:"redirect_uri"`
	Scope               string `json:"scope"`
	Resource            string `json:"resource"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	ExpiresAt           int64  `json:"expires_at"`
	// UsedAt and GrantID are set once the code was exchanged. The record is
	// kept until it expires so a second use can be recognised and the tokens
	// from the first use revoked.
	UsedAt  int64  `json:"used_at,omitempty"`
	GrantID string `json:"grant_id,omitempty"`
}

type accessTokenRecord struct {
	// Token: see sessionRecord.Token.
	Token     string `json:"token,omitempty"`
	ClientID  string `json:"client_id"`
	GrantID   string `json:"grant_id,omitempty"`
	UserID    string `json:"user_id"`
	Scope     string `json:"scope"`
	Resource  string `json:"resource"`
	ExpiresAt int64  `json:"expires_at"`
	IssuedAt  int64  `json:"issued_at"`
}

type refreshTokenRecord struct {
	// Token: see sessionRecord.Token.
	Token     string `json:"token,omitempty"`
	ClientID  string `json:"client_id"`
	GrantID   string `json:"grant_id,omitempty"`
	UserID    string `json:"user_id"`
	Scope     string `json:"scope"`
	Resource  string `json:"resource"`
	ExpiresAt int64  `json:"expires_at"`
	IssuedAt  int64  `json:"issued_at"`
	// RotatedAt is set once the token was exchanged for a new one. It stays
	// valid until RotatedAt plus the reuse grace period.
	RotatedAt int64 `json:"rotated_at,omitempty"`
}

type personalTokenRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	TokenHash string `json:"token_hash"`
	UserID    string `json:"user_id"`
	Scope     string `json:"scope"`
	Resource  string `json:"resource,omitempty"`
	// Resources are the MCP servers the token may be used on. A token
	// without them dates from before route-bound personal tokens.
	Resources  []string `json:"resources,omitempty"`
	CreatedAt  int64    `json:"created_at"`
	ExpiresAt  int64    `json:"expires_at,omitempty"`
	LastUsedAt int64    `json:"last_used_at,omitempty"`
}

type routeSecretRecord struct {
	Env                 map[string]string `json:"env,omitempty"`
	UpstreamBearer      string            `json:"upstream_bearer,omitempty"`
	UserUpstreamBearers map[string]string `json:"user_upstream_bearers,omitempty"`
	ForwardHeaders      map[string]string `json:"forward_headers,omitempty"`
	// UpstreamOAuthClient is the gateway's own client registration at the
	// upstream's authorization server; UserUpstreamOAuth holds the tokens
	// of each user who connected an account there, by user ID.
	UpstreamOAuthClient *UpstreamOAuthClient           `json:"upstream_oauth_client,omitempty"`
	UserUpstreamOAuth   map[string]*UpstreamOAuthToken `json:"user_upstream_oauth,omitempty"`
	UpdatedAt           int64                          `json:"updated_at"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

type authorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	State               string
	Scope               string
	Resource            string
	CodeChallenge       string
	CodeChallengeMethod string
}

func NewManager(cfg Config) (*Manager, error) {
	if !ValidSecondFactorMode(cfg.RequireSecondFactor) {
		return nil, fmt.Errorf("RequireSecondFactor must be off, admins or all, got %q", cfg.RequireSecondFactor)
	}
	manager := &Manager{
		cfg:     cfg,
		limiter: newAttemptLimiter(),
		data: &storeData{
			Users:          make(map[string]*userRecord),
			Groups:         make(map[string]*groupRecord),
			EmailIndex:     make(map[string]string),
			Sessions:       make(map[string]*sessionRecord),
			Clients:        make(map[string]*clientRecord),
			AuthCodes:      make(map[string]*authCodeRecord),
			AccessTokens:   make(map[string]*accessTokenRecord),
			RefreshTokens:  make(map[string]*refreshTokenRecord),
			PersonalTokens: make(map[string]*personalTokenRecord),
			RouteSecrets:   make(map[string]*routeSecretRecord),
		},
	}

	if err := manager.load(); err != nil {
		return nil, err
	}
	if err := manager.ensureBootstrapUser(cfg.BootstrapEmail, cfg.BootstrapPassword); err != nil {
		return nil, err
	}

	return manager, nil
}

func (m *Manager) ChallengeHeader(resourceMetadataURL string, scope string) string {
	if strings.TrimSpace(scope) == "" {
		return fmt.Sprintf(`Bearer realm="mcp-oauth-gateway", resource_metadata="%s"`, resourceMetadataURL)
	}
	return fmt.Sprintf(`Bearer realm="mcp-oauth-gateway", resource_metadata="%s", scope="%s"`, resourceMetadataURL, scope)
}

func (m *Manager) SetResourceAccessChecker(checker ResourceAccessChecker) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resourceAccessChecker = checker
}

func (m *Manager) SetResourceLister(lister ResourceLister) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resourceLister = lister
}

func (m *Manager) HandleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}

	baseURL := m.baseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                 baseURL,
		"authorization_endpoint": baseURL + "/authorize",
		"token_endpoint":         baseURL + "/token",
		"registration_endpoint":  baseURL + "/register",
		"registration_endpoint_auth_methods_supported":   []string{"none"},
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{"mcp"},
		"subject_types_supported":                        []string{"public"},
		"client_id_metadata_document_supported":          false,
		"authorization_response_iss_parameter_supported": true,
	})
}

func (m *Manager) HandleOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	m.HandleAuthorizationServerMetadata(w, r)
}

func (m *Manager) WriteProtectedResourceMetadata(w http.ResponseWriter, r *http.Request, resourceURL string, scopes []string, authorizationServers []string, documentationURL string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}

	if len(authorizationServers) == 0 {
		authorizationServers = []string{m.baseURL(r)}
	}
	payload := map[string]any{
		"resource":                 resourceURL,
		"authorization_servers":    authorizationServers,
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         scopes,
	}
	if strings.TrimSpace(documentationURL) != "" {
		payload["resource_documentation"] = documentationURL
	}

	writeJSON(w, http.StatusOK, payload)
}

func (m *Manager) HandleClientRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	setNoStoreHeaders(w)

	// Registration is open to anyone, so bound how fast one client can fill
	// the store.
	registrationKey := "dcr-ip:" + m.clientIP(r)
	if m.limiter.blockedFor(registrationKey) > 0 || m.limiter.record(registrationKey, registrationIPLimit, registrationIPWindow, registrationIPWindow) {
		w.Header().Set("Retry-After", strconv.Itoa(int(registrationIPWindow.Seconds())))
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many client registrations; try again later")
		return
	}

	var payload clientMetadataRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxClientMetadataBytes)).Decode(&payload); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON payload")
		return
	}

	client, err := m.registerClientFromMetadata(payload)
	if errors.Is(err, ErrTooManyClients) {
		// Not the client's fault and not permanent: unused registrations are
		// pruned after their grace period.
		log.Printf("oauth client registration refused: registry full")
		w.Header().Set("Retry-After", strconv.Itoa(int(unusedClientGracePeriod.Seconds())))
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", err.Error())
		return
	}
	if err != nil {
		log.Printf("oauth client registration failed name=%q auth_method=%q err=%v", payload.ClientName, payload.TokenEndpointAuthMethod, err)
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}

	log.Printf("oauth client registered client_id=%s name=%q auth_method=%s redirect_uris=%d", client.ID, client.Name, client.TokenEndpointAuthMethod, len(client.RedirectURIs))
	writeJSON(w, http.StatusCreated, m.clientInformationResponse(r, client))
}

func (m *Manager) HandleClientConfiguration(w http.ResponseWriter, r *http.Request) {
	clientID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/register/"), "/")
	if clientID == "" || strings.Contains(clientID, "/") {
		http.NotFound(w, r)
		return
	}

	setNoStoreHeaders(w)
	switch r.Method {
	case http.MethodGet:
		client, err := m.clientForRegistrationAccess(clientID, r.Header.Get("Authorization"))
		if err != nil {
			writeRegistrationAccessError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, m.clientInformationResponse(r, client))
	case http.MethodPut:
		var payload clientMetadataRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxClientMetadataBytes)).Decode(&payload); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON payload")
			return
		}
		client, err := m.updateClientRegistration(clientID, r.Header.Get("Authorization"), payload)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidClient), errors.Is(err, ErrInvalidToken):
				writeRegistrationAccessError(w, err)
			default:
				writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, m.clientInformationResponse(r, client))
	case http.MethodDelete:
		if err := m.deleteClientRegistration(clientID, r.Header.Get("Authorization")); err != nil {
			writeRegistrationAccessError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func (m *Manager) clientInformationResponse(r *http.Request, client *clientRecord) map[string]any {
	response := map[string]any{
		"registration_access_token":  client.RegistrationAccessToken,
		"registration_client_uri":    m.baseURL(r) + "/register/" + url.PathEscape(client.ID),
		"client_id":                  client.ID,
		"client_name":                client.Name,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                client.GrantTypes,
		"response_types":             client.ResponseTypes,
		"token_endpoint_auth_method": client.TokenEndpointAuthMethod,
		"client_id_issued_at":        client.CreatedAt,
	}
	if client.TokenEndpointAuthMethod != "none" {
		response["client_secret"] = client.Secret
		response["client_secret_expires_at"] = 0
	}
	if strings.TrimSpace(client.Scope) != "" {
		response["scope"] = client.Scope
	}
	if strings.TrimSpace(client.ClientURI) != "" {
		response["client_uri"] = client.ClientURI
	}
	if strings.TrimSpace(client.LogoURI) != "" {
		response["logo_uri"] = client.LogoURI
	}
	if strings.TrimSpace(client.TOSURI) != "" {
		response["tos_uri"] = client.TOSURI
	}
	if strings.TrimSpace(client.PolicyURI) != "" {
		response["policy_uri"] = client.PolicyURI
	}
	if strings.TrimSpace(client.JwksURI) != "" {
		response["jwks_uri"] = client.JwksURI
	}
	if len(client.Contacts) > 0 {
		response["contacts"] = client.Contacts
	}
	if strings.TrimSpace(client.SoftwareID) != "" {
		response["software_id"] = client.SoftwareID
	}
	if strings.TrimSpace(client.SoftwareVersion) != "" {
		response["software_version"] = client.SoftwareVersion
	}
	return response
}

func (m *Manager) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.handleAuthorizeGet(w, r)
	case http.MethodPost:
		m.handleAuthorizePost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func (m *Manager) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}

	setNoStoreHeaders(w)

	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	switch r.FormValue("grant_type") {
	case "authorization_code":
		m.handleAuthorizationCodeExchange(w, r)
	case "refresh_token":
		m.handleRefreshTokenExchange(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (m *Manager) HandleAccountRegister(w http.ResponseWriter, r *http.Request) {
	if !m.cfg.AllowSelfSignup {
		http.Error(w, "self-signup is disabled", http.StatusForbidden)
		return
	}

	switch r.Method {
	case http.MethodGet:
		csrfToken := m.ensureCSRFCookie(w, r)
		renderHTML(w, registerTemplate, map[string]any{
			"CSRFToken": csrfToken,
			"Next":      r.URL.Query().Get("next"),
			"Title":     m.cfg.PortalTitle,
		})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		if !m.validateCSRFCookie(r) {
			http.Error(w, "invalid CSRF token", http.StatusBadRequest)
			return
		}

		email := r.FormValue("email")
		password := r.FormValue("password")
		next := sanitizeNext(r.FormValue("next"))

		user, err := m.registerUser(email, password)
		if err != nil {
			renderHTML(w, registerTemplate, map[string]any{
				"CSRFToken": m.ensureCSRFCookie(w, r),
				"Next":      next,
				"Error":     err.Error(),
				"Email":     email,
				"Title":     m.cfg.PortalTitle,
			})
			return
		}
		if _, err := m.finishPasswordStep(w, r, user.ID, next); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func (m *Manager) HandleAccountLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		renderHTML(w, loginTemplate, map[string]any{
			"CSRFToken": m.ensureCSRFCookie(w, r),
			"Next":      r.URL.Query().Get("next"),
			"Title":     m.cfg.PortalTitle,
		})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		if !m.validateCSRFCookie(r) {
			http.Error(w, "invalid CSRF token", http.StatusBadRequest)
			return
		}

		email := r.FormValue("email")
		password := r.FormValue("password")
		next := sanitizeNext(r.FormValue("next"))
		throttleEmail := normalizeEmail(email)
		clientIP := m.clientIP(r)

		renderLoginError := func(status int, message string) {
			renderHTMLStatus(w, status, loginTemplate, map[string]any{
				"CSRFToken": m.ensureCSRFCookie(w, r),
				"Next":      next,
				"Error":     message,
				"Email":     email,
				"Title":     m.cfg.PortalTitle,
			})
		}
		// Checking the block, verifying the password and counting a failure
		// are separate steps. Without this lock a burst of parallel guesses
		// for one account would all pass the check before the first failure
		// is counted.
		unlockLogin := m.loginLocks.lock(throttleEmail)
		defer unlockLogin()
		if blocked := m.loginBlockedFor(throttleEmail, clientIP); blocked > 0 {
			minutes := int(blocked/time.Minute) + 1
			w.Header().Set("Retry-After", strconv.Itoa(int(blocked.Seconds())+1))
			log.Printf("login throttled email=%q client=%s retry_after=%s", throttleEmail, clientIP, blocked.Round(time.Second))
			renderLoginError(http.StatusTooManyRequests, fmt.Sprintf("Zu viele Fehlversuche. Bitte in %d Minuten erneut versuchen.", minutes))
			return
		}

		user, err := m.authenticateUser(email, password)
		if err != nil {
			m.recordLoginFailure(throttleEmail, clientIP)
			log.Printf("login failed email=%q client=%s", throttleEmail, clientIP)
			renderLoginError(http.StatusOK, "Invalid email or password")
			return
		}
		// With a second step still to come the login has not succeeded
		// yet: the failure count is only cleared once it has, so a known
		// password does not buy fresh guesses at the code.
		done, err := m.finishPasswordStep(w, r, user.ID, next)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if done {
			m.recordLoginSuccess(throttleEmail, clientIP)
			log.Printf("login succeeded email=%q client=%s admin=%t", user.Email, clientIP, user.IsAdmin)
		} else {
			log.Printf("login password accepted, second step pending email=%q client=%s", user.Email, clientIP)
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func (m *Manager) HandleAccountLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	if token := m.sessionToken(r); token != "" {
		_ = m.deleteSession(token)
	}
	m.expireSessionCookie(w, r, m.sessionCookieNameFor(r))
	m.dropLegacySessionCookie(w, r)
	http.Redirect(w, r, "/account/login", http.StatusFound)
}

func (m *Manager) HandleAccount(w http.ResponseWriter, r *http.Request) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account"), http.StatusFound)
		return
	}

	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}

	m.renderAccount(w, r, identity, strings.TrimSpace(r.URL.Query().Get("notice")), strings.TrimSpace(r.URL.Query().Get("error")))
}

func (m *Manager) HandleAccountPassword(w http.ResponseWriter, r *http.Request) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account"), http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	if err := m.confirmSecondFactor(r, identity); err != nil {
		m.renderAccount(w, r, identity, "", err.Error())
		return
	}
	newPassword := r.FormValue("new_password")
	if newPassword != r.FormValue("confirm_password") {
		m.renderAccount(w, r, identity, "", "New password confirmation does not match")
		return
	}
	keepSession := m.sessionToken(r)
	if err := m.changeUserPassword(identity.UserID, r.FormValue("current_password"), newPassword, keepSession, r.FormValue("revoke_personal_tokens") == "1"); err != nil {
		m.renderAccount(w, r, identity, "", err.Error())
		return
	}

	http.Redirect(w, r, "/account?notice="+url.QueryEscape("Password updated"), http.StatusFound)
}

func (m *Manager) HandleAccountDeviceDelete(w http.ResponseWriter, r *http.Request) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account"), http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	if err := m.RevokeUserDevice(identity.UserID, r.FormValue("device_id")); err != nil {
		http.Redirect(w, r, "/account?error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}
	http.Redirect(w, r, "/account?notice="+url.QueryEscape("Device access revoked"), http.StatusFound)
}

func (m *Manager) HandleAccountTokenCreate(w http.ResponseWriter, r *http.Request) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account"), http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	if err := m.confirmSecondFactor(r, identity); err != nil {
		m.renderAccount(w, r, identity, "", err.Error(), "")
		return
	}
	days := 180
	if rawDays := strings.TrimSpace(r.FormValue("expires_days")); rawDays != "" {
		parsedDays, err := strconv.Atoi(rawDays)
		if err != nil || parsedDays < 1 || parsedDays > 3650 {
			m.renderAccount(w, r, identity, "", "Token validity must be between 1 and 3650 days", "")
			return
		}
		days = parsedDays
	}
	resources, err := m.personalTokenResourcesFromForm(identity, r.Form["resources"])
	if err != nil {
		m.renderAccount(w, r, identity, "", err.Error(), "")
		return
	}
	rawToken, _, err := m.CreatePersonalAccessToken(identity.UserID, r.FormValue("name"), time.Duration(days)*24*time.Hour, resources...)
	if err != nil {
		m.renderAccount(w, r, identity, "", err.Error(), "")
		return
	}
	m.renderAccount(w, r, identity, "Bearer token created. Copy it now; it will not be shown again.", "", rawToken)
}

// personalTokenResourcesFromForm checks the routes ticked in the token form.
// At least one is required, and each must be an MCP server the user may use
// right now.
func (m *Manager) personalTokenResourcesFromForm(identity *Identity, chosen []string) ([]string, error) {
	allowed := make(map[string]string)
	for _, option := range m.accountResourceOptions(identity) {
		allowed[normalizeResource(option.URL)] = option.URL
	}
	seen := make(map[string]struct{}, len(chosen))
	resources := make([]string, 0, len(chosen))
	for _, raw := range chosen {
		key := normalizeResource(raw)
		if strings.TrimSpace(raw) == "" {
			continue
		}
		resource, ok := allowed[key]
		if !ok {
			return nil, fmt.Errorf("Bearer Token nicht erstellt: Eine gewaehlte Route gibt es nicht oder du darfst sie nicht nutzen.")
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		resources = append(resources, resource)
	}
	if len(resources) == 0 {
		return nil, fmt.Errorf("Bearer Token nicht erstellt: Bitte mindestens eine Route auswaehlen.")
	}
	return resources, nil
}

// accountResourceOptions returns the MCP servers identity may use, for the
// route choice of a personal token.
func (m *Manager) accountResourceOptions(identity *Identity) []ResourceOption {
	m.mu.Lock()
	lister := m.resourceLister
	m.mu.Unlock()
	if lister == nil {
		return nil
	}
	// Called without the lock: the lister reads through the manager.
	return lister(identity)
}

func (m *Manager) HandleAccountTokenDelete(w http.ResponseWriter, r *http.Request) {
	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape("/account"), http.StatusFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	if err := m.RevokeUserPersonalAccessToken(identity.UserID, r.FormValue("token_id")); err != nil {
		m.renderAccount(w, r, identity, "", err.Error(), "")
		return
	}
	http.Redirect(w, r, "/account?notice="+url.QueryEscape("Bearer token revoked"), http.StatusFound)
}

func (m *Manager) renderAccount(w http.ResponseWriter, r *http.Request, identity *Identity, notice, errText string, newBearerToken ...string) {
	token := ""
	if len(newBearerToken) > 0 {
		token = newBearerToken[0]
	}
	m.mu.Lock()
	lister := m.accountConnections
	m.mu.Unlock()
	var connections []AccountConnection
	if lister != nil {
		// Called without the lock: the lister reads tokens through the manager.
		connections = lister(identity)
	}
	factor := m.secondFactorStatus(identity.UserID)
	needed := m.secondFactorCodeNeeded(r, identity.UserID)
	needPasskey := needed && len(factor.Passkeys) > 0 && m.passkeysAvailable()
	renderHTML(w, accountTemplate, map[string]any{
		"Connections":    connections,
		"CSRFToken":      m.ensureCSRFCookie(w, r),
		"Email":          identity.Email,
		"IsAdmin":        identity.IsAdmin,
		"GroupNames":     identity.GroupNames,
		"Devices":        m.ListUserDevices(identity.UserID),
		"PersonalTokens": m.ListUserPersonalAccessTokens(identity.UserID),
		"TokenRoutes":    m.accountResourceOptions(identity),
		"UnboundRefused": m.cfg.RequireBoundPersonalTokens,
		"SecondFactor":   factor,
		"NeedCode":       needed,
		"CodeLabel":      secondFactorCodeLabel(factor),
		"NeedPasskey":    needPasskey,
		"PasskeyNext":    "/account",
		"PasskeyScript":  needPasskey,
		"Notice":         notice,
		"Error":          errText,
		"NewBearerToken": token,
		"Title":          m.cfg.PortalTitle,
	})
}

func (m *Manager) ValidateAccessToken(token, resource string) (*Identity, error) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	record, ok := m.data.AccessTokens[tokenKey(token)]
	if ok {
		if record.ExpiresAt <= now.Unix() {
			delete(m.data.AccessTokens, tokenKey(token))
			_ = m.saveLocked()
			return nil, ErrTokenExpired
		}
		if !m.tokenValidForResource(record.Resource, resource) {
			return nil, ErrInvalidToken
		}
		if m.clientRefusedLocked(record.ClientID) {
			return nil, ErrInvalidToken
		}

		user, ok := m.data.Users[record.UserID]
		if !ok {
			return nil, ErrInvalidToken
		}

		identity := m.identityForUserLocked(user)
		identity.CredentialKind = CredentialOAuth
		identity.ClientID = record.ClientID
		identity.DeviceID = grantDeviceID(record.UserID, record.ClientID, record.Resource)
		identity.CredentialID = oauthCredentialID(record.GrantID, identity.DeviceID)
		return identity, nil
	}

	tokenHash := hashPersonalAccessToken(token)
	for _, personalToken := range m.data.PersonalTokens {
		if !subtleConstantTimeEqual(personalToken.TokenHash, tokenHash) {
			continue
		}
		if personalToken.ExpiresAt > 0 && personalToken.ExpiresAt <= now.Unix() {
			delete(m.data.PersonalTokens, personalToken.ID)
			_ = m.saveLocked()
			return nil, ErrTokenExpired
		}
		if !m.personalTokenValidForResource(personalToken, resource) {
			return nil, ErrInvalidToken
		}
		user, ok := m.data.Users[personalToken.UserID]
		if !ok {
			return nil, ErrInvalidToken
		}
		if now.Unix()-personalToken.LastUsedAt > 60 {
			personalToken.LastUsedAt = now.Unix()
			_ = m.saveLocked()
		}
		identity := m.identityForUserLocked(user)
		identity.CredentialKind = CredentialPersonalToken
		identity.CredentialID = personalToken.ID
		return identity, nil
	}

	return nil, ErrInvalidToken
}

func WithIdentity(ctx context.Context, identity *Identity) context.Context {
	return context.WithValue(ctx, identityContextKey, identity)
}

func IdentityFromContext(ctx context.Context) *Identity {
	value := ctx.Value(identityContextKey)
	identity, _ := value.(*Identity)
	return identity
}

func BaseURLFromRequest(r *http.Request) string {
	scheme := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}

	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}

	return scheme + "://" + host
}

func requestIsSecure(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") || r.TLS != nil
}

func (m *Manager) baseURL(r *http.Request) string {
	if strings.TrimSpace(m.cfg.PublicBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(m.cfg.PublicBaseURL), "/")
	}
	return BaseURLFromRequest(r)
}

// tokenValidForResource reports whether a token issued for tokenResource may
// be used on requested. OAuth tokens must name exactly that resource; a token
// without a resource, or for the gateway as a whole, is only accepted when
// unbound tokens are allowed. Personal tokens have their own rule, see
// personalTokenValidForResource.
func (m *Manager) tokenValidForResource(tokenResource, requested string) bool {
	if strings.TrimSpace(tokenResource) != "" && normalizeResource(tokenResource) == normalizeResource(requested) {
		return true
	}
	if strings.TrimSpace(tokenResource) == "" || m.isGatewayWideResource(tokenResource) {
		return m.cfg.AllowUnboundTokens
	}
	return false
}

// personalTokenValidForResource reports whether a personal token may be used
// on requested. A token with a route list is good on exactly those MCP
// servers and nowhere else, also not for the gateway as a whole. A token
// without one is an old gateway-wide token: it stays valid everywhere until
// RequireBoundPersonalTokens is switched on.
func (m *Manager) personalTokenValidForResource(record *personalTokenRecord, requested string) bool {
	if len(record.Resources) > 0 {
		want := normalizeResource(requested)
		for _, resource := range record.Resources {
			if normalizeResource(resource) == want {
				return true
			}
		}
		return false
	}
	if strings.TrimSpace(record.Resource) != "" && !m.isGatewayWideResource(record.Resource) {
		return normalizeResource(record.Resource) == normalizeResource(requested)
	}
	return !m.cfg.RequireBoundPersonalTokens
}

func (m *Manager) isGatewayWideResource(resource string) bool {
	baseURL := strings.TrimSpace(m.cfg.PublicBaseURL)
	return baseURL != "" && normalizeResource(resource) == normalizeResource(baseURL)
}

func (m *Manager) load() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	payload, err := os.ReadFile(m.cfg.StorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("failed to read auth store: %w", err)
	}

	var stored encryptedStoreFile
	if err := json.Unmarshal(payload, &stored); err != nil {
		return fmt.Errorf("failed to decode auth store metadata: %w", err)
	}

	nonce, err := base64.RawStdEncoding.DecodeString(stored.Nonce)
	if err != nil {
		return fmt.Errorf("failed to decode auth store nonce: %w", err)
	}
	ciphertext, err := base64.RawStdEncoding.DecodeString(stored.Ciphertext)
	if err != nil {
		return fmt.Errorf("failed to decode auth store ciphertext: %w", err)
	}

	plaintext, err := decrypt(m.cfg.MasterKey, nonce, ciphertext)
	if err != nil {
		return fmt.Errorf("failed to decrypt auth store: %w", err)
	}

	var data storeData
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return fmt.Errorf("failed to decode auth store: %w", err)
	}

	if data.Users == nil {
		data.Users = make(map[string]*userRecord)
	}
	if data.Groups == nil {
		data.Groups = make(map[string]*groupRecord)
	}
	if data.EmailIndex == nil {
		data.EmailIndex = make(map[string]string)
	}
	if data.Sessions == nil {
		data.Sessions = make(map[string]*sessionRecord)
	}
	if data.Clients == nil {
		data.Clients = make(map[string]*clientRecord)
	}
	if data.AuthCodes == nil {
		data.AuthCodes = make(map[string]*authCodeRecord)
	}
	if data.AccessTokens == nil {
		data.AccessTokens = make(map[string]*accessTokenRecord)
	}
	if data.RefreshTokens == nil {
		data.RefreshTokens = make(map[string]*refreshTokenRecord)
	}
	if data.PersonalTokens == nil {
		data.PersonalTokens = make(map[string]*personalTokenRecord)
	}
	if data.RouteSecrets == nil {
		data.RouteSecrets = make(map[string]*routeSecretRecord)
	}
	for _, user := range data.Users {
		user.GroupIDs = filterExistingGroupIDs(user.GroupIDs, data.Groups)
	}
	now := time.Now()
	storeChanged := false
	for _, client := range data.Clients {
		if client.RegistrationAccessToken == "" {
			client.RegistrationAccessToken = randomToken(48)
			storeChanged = true
		}
		if client.UpdatedAt == 0 {
			client.UpdatedAt = client.CreatedAt
			storeChanged = true
		}
	}

	if hashStoredTokens(&data) {
		storeChanged = true
	}

	m.data = &data
	m.cleanupLocked(now)
	if storeChanged {
		return m.saveLocked()
	}
	return nil
}

func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.cfg.StorePath), 0o700); err != nil {
		return fmt.Errorf("failed to create auth store directory: %w", err)
	}

	plaintext, err := json.Marshal(m.data)
	if err != nil {
		return fmt.Errorf("failed to encode auth store: %w", err)
	}

	nonce, ciphertext, err := encrypt(m.cfg.MasterKey, plaintext)
	if err != nil {
		return fmt.Errorf("failed to encrypt auth store: %w", err)
	}

	stored := encryptedStoreFile{
		Version:    1,
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(ciphertext),
	}

	payload, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode auth store file: %w", err)
	}

	tempPath := m.cfg.StorePath + ".tmp"
	if err := os.WriteFile(tempPath, payload, 0o600); err != nil {
		return fmt.Errorf("failed to write auth store: %w", err)
	}
	if err := os.Rename(tempPath, m.cfg.StorePath); err != nil {
		return fmt.Errorf("failed to replace auth store: %w", err)
	}
	return nil
}

func (m *Manager) cleanupLocked(now time.Time) {
	nowUnix := now.Unix()

	for token, session := range m.data.Sessions {
		if session.ExpiresAt <= nowUnix {
			delete(m.data.Sessions, token)
		}
	}
	for code, record := range m.data.AuthCodes {
		if record.ExpiresAt <= nowUnix {
			delete(m.data.AuthCodes, code)
		}
	}
	for token, record := range m.data.AccessTokens {
		if record.ExpiresAt <= nowUnix {
			delete(m.data.AccessTokens, token)
		}
	}
	for token, record := range m.data.RefreshTokens {
		// Rotated tokens are kept for a while after their grace period so a
		// later reuse can still be recognised (see refreshToken).
		if record.ExpiresAt <= nowUnix || (record.RotatedAt > 0 && record.RotatedAt+int64(rotatedRefreshTokenRetention.Seconds()) <= nowUnix) {
			delete(m.data.RefreshTokens, token)
		}
	}
	for tokenID, record := range m.data.PersonalTokens {
		if record.ExpiresAt > 0 && record.ExpiresAt <= nowUnix {
			delete(m.data.PersonalTokens, tokenID)
		}
	}
}

func (m *Manager) registerClient(name string, redirectURIs, grantTypes, responseTypes []string, authMethod string) (*clientRecord, error) {
	return m.registerClientFromMetadata(clientMetadataRequest{
		ClientName:              name,
		RedirectURIs:            redirectURIs,
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		TokenEndpointAuthMethod: authMethod,
	})
}

func (m *Manager) registerClientFromMetadata(payload clientMetadataRequest) (*clientRecord, error) {
	metadata, err := m.normalizeClientMetadata(payload)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	client := metadata
	client.ID = randomToken(24)
	client.Secret = clientSecretForAuthMethod(client.TokenEndpointAuthMethod)
	client.RegistrationAccessToken = randomToken(48)
	client.CreatedAt = now.Unix()
	client.UpdatedAt = now.Unix()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if err := m.makeRoomForClientLocked(now); err != nil {
		return nil, err
	}
	m.data.Clients[client.ID] = client
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return client, nil
}

// makeRoomForClientLocked keeps the number of registered clients bounded.
// At the limit it first drops clients that never obtained a token and are
// older than the grace period; if none can go, registration is refused.
func (m *Manager) makeRoomForClientLocked(now time.Time) error {
	if len(m.data.Clients) < maxRegisteredClients {
		return nil
	}
	inUse := make(map[string]bool, len(m.data.Clients))
	for _, record := range m.data.AuthCodes {
		inUse[record.ClientID] = true
	}
	for _, record := range m.data.AccessTokens {
		inUse[record.ClientID] = true
	}
	for _, record := range m.data.RefreshTokens {
		inUse[record.ClientID] = true
	}
	cutoff := now.Add(-unusedClientGracePeriod).Unix()
	removed := 0
	for id, client := range m.data.Clients {
		if !inUse[id] && client.UpdatedAt < cutoff {
			delete(m.data.Clients, id)
			removed++
		}
	}
	if removed > 0 {
		log.Printf("oauth client registry pruned unused_clients=%d remaining=%d", removed, len(m.data.Clients))
	}
	if len(m.data.Clients) >= maxRegisteredClients {
		return ErrTooManyClients
	}
	return nil
}

func (m *Manager) normalizeClientMetadata(payload clientMetadataRequest) (*clientRecord, error) {
	name := strings.TrimSpace(payload.ClientName)
	if strings.TrimSpace(name) == "" {
		name = "MCP Client"
	}
	if len(name) > 200 {
		return nil, fmt.Errorf("client_name is too long")
	}
	redirectURIs := dedupeStrings(payload.RedirectURIs)
	if len(redirectURIs) == 0 {
		return nil, fmt.Errorf("redirect_uris must not be empty")
	}
	if len(redirectURIs) > maxClientRedirectURIs {
		return nil, fmt.Errorf("at most %d redirect_uris are allowed", maxClientRedirectURIs)
	}
	for _, redirectURI := range redirectURIs {
		if err := m.validateRedirectURI(redirectURI); err != nil {
			return nil, err
		}
	}

	grantTypes := dedupeStrings(payload.GrantTypes)
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}
	if err := validateSupportedGrantTypes(grantTypes); err != nil {
		return nil, err
	}

	responseTypes := dedupeStrings(payload.ResponseTypes)
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	if err := validateSupportedResponseTypes(responseTypes); err != nil {
		return nil, err
	}
	if slices.Contains(grantTypes, "authorization_code") != slices.Contains(responseTypes, "code") {
		return nil, fmt.Errorf("grant_types and response_types are inconsistent")
	}

	authMethod := strings.TrimSpace(payload.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	if !supportedTokenEndpointAuthMethod(authMethod) {
		return nil, fmt.Errorf("token_endpoint_auth_method must be one of: none, client_secret_post, client_secret_basic")
	}

	client := &clientRecord{
		Name:                    name,
		RedirectURIs:            redirectURIs,
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		TokenEndpointAuthMethod: authMethod,
		Scope:                   strings.TrimSpace(payload.Scope),
		ClientURI:               strings.TrimSpace(payload.ClientURI),
		LogoURI:                 strings.TrimSpace(payload.LogoURI),
		TOSURI:                  strings.TrimSpace(payload.TOSURI),
		PolicyURI:               strings.TrimSpace(payload.PolicyURI),
		JwksURI:                 strings.TrimSpace(payload.JwksURI),
		Contacts:                dedupeStrings(payload.Contacts),
		SoftwareID:              strings.TrimSpace(payload.SoftwareID),
		SoftwareVersion:         strings.TrimSpace(payload.SoftwareVersion),
	}
	if client.Scope == "" {
		client.Scope = "mcp"
	}
	for _, value := range append([]string{client.Scope, client.SoftwareID, client.SoftwareVersion}, client.Contacts...) {
		if len(value) > maxClientMetadataLength {
			return nil, fmt.Errorf("client metadata value is too long")
		}
	}
	if len(client.Contacts) > 10 {
		return nil, fmt.Errorf("too many contacts")
	}
	for _, rawURI := range []string{client.ClientURI, client.LogoURI, client.TOSURI, client.PolicyURI, client.JwksURI} {
		if rawURI == "" {
			continue
		}
		if len(rawURI) > maxClientMetadataLength {
			return nil, fmt.Errorf("metadata URI is too long")
		}
		if err := validateAbsoluteResource(rawURI); err != nil {
			return nil, fmt.Errorf("metadata URI must be absolute: %s", rawURI)
		}
	}
	total := len(client.Name) + len(client.Scope) + len(client.SoftwareID) + len(client.SoftwareVersion) +
		len(client.ClientURI) + len(client.LogoURI) + len(client.TOSURI) + len(client.PolicyURI) + len(client.JwksURI)
	for _, values := range [][]string{client.RedirectURIs, client.Contacts} {
		for _, value := range values {
			total += len(value)
		}
	}
	if total > maxClientMetadataTotalBytes {
		return nil, fmt.Errorf("client metadata is too large; at most %d bytes in total are allowed", maxClientMetadataTotalBytes)
	}
	return client, nil
}

func (m *Manager) clientForRegistrationAccess(clientID, authorizationHeader string) (*clientRecord, error) {
	token, err := registrationAccessTokenFromHeader(authorizationHeader)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(time.Now())

	client, ok := m.data.Clients[clientID]
	if !ok {
		return nil, ErrInvalidClient
	}
	if client.RegistrationAccessToken == "" || !subtleConstantTimeEqual(client.RegistrationAccessToken, token) {
		return nil, ErrInvalidToken
	}
	return client, nil
}

func (m *Manager) updateClientRegistration(clientID, authorizationHeader string, payload clientMetadataRequest) (*clientRecord, error) {
	token, err := registrationAccessTokenFromHeader(authorizationHeader)
	if err != nil {
		return nil, err
	}
	metadata, err := m.normalizeClientMetadata(payload)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(payload.ClientID) != clientID {
		return nil, fmt.Errorf("client_id must match the client configuration endpoint")
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	client, ok := m.data.Clients[clientID]
	if !ok {
		return nil, ErrInvalidClient
	}
	if client.RegistrationAccessToken == "" || !subtleConstantTimeEqual(client.RegistrationAccessToken, token) {
		return nil, ErrInvalidToken
	}
	if client.Secret != "" && strings.TrimSpace(payload.ClientSecret) != "" && !subtleConstantTimeEqual(client.Secret, payload.ClientSecret) {
		return nil, ErrInvalidClient
	}

	secret := client.Secret
	if client.TokenEndpointAuthMethod != metadata.TokenEndpointAuthMethod {
		secret = clientSecretForAuthMethod(metadata.TokenEndpointAuthMethod)
	}
	client.Secret = secret
	client.Name = metadata.Name
	client.RedirectURIs = metadata.RedirectURIs
	client.GrantTypes = metadata.GrantTypes
	client.ResponseTypes = metadata.ResponseTypes
	client.TokenEndpointAuthMethod = metadata.TokenEndpointAuthMethod
	client.Scope = metadata.Scope
	client.ClientURI = metadata.ClientURI
	client.LogoURI = metadata.LogoURI
	client.TOSURI = metadata.TOSURI
	client.PolicyURI = metadata.PolicyURI
	client.JwksURI = metadata.JwksURI
	client.Contacts = metadata.Contacts
	client.SoftwareID = metadata.SoftwareID
	client.SoftwareVersion = metadata.SoftwareVersion
	client.UpdatedAt = now.Unix()

	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return client, nil
}

func (m *Manager) deleteClientRegistration(clientID, authorizationHeader string) error {
	token, err := registrationAccessTokenFromHeader(authorizationHeader)
	if err != nil {
		return err
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	client, ok := m.data.Clients[clientID]
	if !ok {
		return ErrInvalidClient
	}
	if client.RegistrationAccessToken == "" || !subtleConstantTimeEqual(client.RegistrationAccessToken, token) {
		return ErrInvalidToken
	}

	m.deleteClientLocked(clientID)
	return m.saveAndNotifyLocked()
}

// deleteClientLocked removes a client together with every code and token
// issued to it.
func (m *Manager) deleteClientLocked(clientID string) {
	delete(m.data.Clients, clientID)
	for code, record := range m.data.AuthCodes {
		if record.ClientID == clientID {
			delete(m.data.AuthCodes, code)
		}
	}
	for token, record := range m.data.AccessTokens {
		if record.ClientID == clientID {
			delete(m.data.AccessTokens, token)
		}
	}
	for token, record := range m.data.RefreshTokens {
		if record.ClientID == clientID {
			delete(m.data.RefreshTokens, token)
		}
	}
}

func supportedTokenEndpointAuthMethod(method string) bool {
	switch strings.TrimSpace(method) {
	case "none", "client_secret_post", "client_secret_basic":
		return true
	default:
		return false
	}
}

func validateSupportedGrantTypes(grantTypes []string) error {
	for _, grantType := range grantTypes {
		switch grantType {
		case "authorization_code", "refresh_token":
		default:
			return fmt.Errorf("unsupported grant_type %q", grantType)
		}
	}
	if !slices.Contains(grantTypes, "authorization_code") {
		return fmt.Errorf("grant_types must include authorization_code")
	}
	return nil
}

func validateSupportedResponseTypes(responseTypes []string) error {
	for _, responseType := range responseTypes {
		if responseType != "code" {
			return fmt.Errorf("unsupported response_type %q", responseType)
		}
	}
	if !slices.Contains(responseTypes, "code") {
		return fmt.Errorf("response_types must include code")
	}
	return nil
}

func clientSecretForAuthMethod(method string) string {
	if method == "none" {
		return ""
	}
	return randomToken(32)
}

func (m *Manager) lazyClientRegistrationMode() string {
	switch mode := strings.ToLower(strings.TrimSpace(m.cfg.LazyClientRegistration)); mode {
	case "off", "open":
		return mode
	default:
		return "allowlist"
	}
}

func validateClientIDForLazyRegistration(clientID string) error {
	clientID = strings.TrimSpace(clientID)
	if len(clientID) < 8 || len(clientID) > 200 {
		return ErrInvalidClient
	}
	if strings.ContainsAny(clientID, "/\\\x00\r\n\t ") {
		return ErrInvalidClient
	}
	return nil
}

func (m *Manager) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	identity, _ := m.identityFromSession(r)

	// Unknown client IDs are accepted lazily (see registerLazyAuthorizeClient),
	// but only a signed-in user makes that registration permanent. Without a
	// session the request is validated and nothing is stored, so anonymous
	// requests cannot fill the client registry.
	params, client, err := m.parseAuthorizeRequest(identity != nil, false, r.URL.Query())
	if err != nil {
		writeAuthorizationRequestError(w, err)
		return
	}

	if identity == nil {
		// Some clients, including Open WebUI, preflight the authorization URL
		// server-side without a user session. We still validate the OAuth request
		// first so stale client registrations return invalid_client and trigger
		// Open WebUI's re-registration path.
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}

	var resourceOptions []ResourceOption
	if m.resourceChoiceNeeded(params.Resource) {
		// The client did not say which MCP server it wants. Instead of a
		// token for all of them, the user binds it to one here.
		params.Resource = ""
		m.mu.Lock()
		lister := m.resourceLister
		m.mu.Unlock()
		if lister != nil {
			resourceOptions = lister(identity)
		}
		if len(resourceOptions) == 0 {
			http.Error(w, "your account has no MCP server it could authorize this client for", http.StatusForbidden)
			return
		}
	} else if err := m.checkResourceAccess(identity, params.Resource); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	csrfToken := m.ensureCSRFCookie(w, r)
	renderHTML(w, authorizeTemplate, map[string]any{
		"ClientName":          client.Name,
		"RedirectHost":        redirectDisplayHost(params.RedirectURI),
		"RedirectIsLocal":     redirectIsLoopback(params.RedirectURI),
		"Resource":            params.Resource,
		"ResourceOptions":     resourceOptions,
		"UnboundAllowed":      m.cfg.AllowUnboundTokens,
		"Scope":               params.Scope,
		"State":               params.State,
		"CSRFToken":           csrfToken,
		"ClientID":            params.ClientID,
		"RedirectURI":         params.RedirectURI,
		"ResponseType":        params.ResponseType,
		"CodeChallenge":       params.CodeChallenge,
		"CodeChallengeMethod": params.CodeChallengeMethod,
		"ResourceValue":       params.Resource,
		"ScopeValue":          params.Scope,
		"Email":               identity.Email,
		"Title":               m.cfg.PortalTitle,
	})
}

func (m *Manager) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !m.validateCSRFCookie(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}

	identity, err := m.identityFromSession(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}

	values := url.Values{}
	for _, key := range []string{"client_id", "redirect_uri", "response_type", "state", "scope", "resource", "code_challenge", "code_challenge_method"} {
		values.Set(key, r.FormValue(key))
	}

	// Declining needs no MCP server: a client that named none must still get
	// its access_denied answer.
	approve := r.FormValue("action") == "approve"
	params, _, err := m.parseAuthorizeRequest(true, approve, values)
	if err != nil {
		writeAuthorizationRequestError(w, err)
		return
	}

	if !approve {
		target, buildErr := buildOAuthErrorRedirectURL(params.RedirectURI, m.baseURL(r), "access_denied", params.State)
		if buildErr != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		completeBrowserRedirect(w, target, "Access denied")
		return
	}
	if err := m.checkResourceAccess(identity, params.Resource); err != nil {
		target, buildErr := buildOAuthErrorRedirectURL(params.RedirectURI, m.baseURL(r), "access_denied", params.State)
		if buildErr != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		completeBrowserRedirect(w, target, "Access denied")
		return
	}

	code, err := m.createAuthorizationCode(identity.UserID, params)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	target, err := buildOAuthCodeRedirectURL(params.RedirectURI, m.baseURL(r), code, params.State)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	completeBrowserRedirect(w, target, "Authorization complete")
}

// resourceChoiceNeeded reports whether an authorization request still lacks
// the one MCP server its token will be bound to. Clients that follow the
// current MCP specification name it in the resource parameter; for the
// others the user picks it on the consent page.
func (m *Manager) resourceChoiceNeeded(resource string) bool {
	if m.cfg.AllowUnboundTokens {
		return false
	}
	return strings.TrimSpace(resource) == "" || m.isGatewayWideResource(resource)
}

// unboundGrantRefused reports whether a stored code or refresh token lacks
// the MCP server binding that is required now.
func (m *Manager) unboundGrantRefused(grantResource string) bool {
	return m.resourceChoiceNeeded(grantResource)
}

// tokenRequestResourceMatches compares the resource parameter of a token
// request with the resource the grant is bound to. A client that names no
// resource, or only the gateway itself, had its MCP server chosen on the
// consent page; for it the parameter says nothing and the grant decides.
func (m *Manager) tokenRequestResourceMatches(requested, grantResource string) bool {
	requested = strings.TrimSpace(requested)
	if requested == "" || m.resourceChoiceNeeded(requested) {
		return true
	}
	return normalizeResource(requested) == normalizeResource(grantResource)
}

// parseAuthorizeRequest validates an authorization request. With
// persistLazyClient false, an unknown client is validated but not stored.
// With requireResource the request must already name its MCP server.
func (m *Manager) parseAuthorizeRequest(persistLazyClient, requireResource bool, values url.Values) (*authorizeParams, *clientRecord, error) {
	params := &authorizeParams{
		ClientID:            strings.TrimSpace(values.Get("client_id")),
		RedirectURI:         strings.TrimSpace(values.Get("redirect_uri")),
		ResponseType:        strings.TrimSpace(values.Get("response_type")),
		State:               strings.TrimSpace(values.Get("state")),
		Scope:               strings.TrimSpace(values.Get("scope")),
		Resource:            strings.TrimSpace(values.Get("resource")),
		CodeChallenge:       strings.TrimSpace(values.Get("code_challenge")),
		CodeChallengeMethod: strings.TrimSpace(values.Get("code_challenge_method")),
	}

	if params.ClientID == "" || params.RedirectURI == "" {
		return nil, nil, fmt.Errorf("client_id and redirect_uri are required")
	}
	if params.ResponseType != "code" {
		return nil, nil, fmt.Errorf("response_type must be code")
	}
	if params.CodeChallenge == "" || params.CodeChallengeMethod != "S256" {
		return nil, nil, fmt.Errorf("PKCE with code_challenge_method=S256 is required")
	}
	if params.Resource != "" {
		if err := validateAbsoluteResource(params.Resource); err != nil {
			return nil, nil, err
		}
	}
	if requireResource && m.resourceChoiceNeeded(params.Resource) {
		return nil, nil, fmt.Errorf("the token must be bound to one MCP server: choose one on the consent page or send the resource parameter (RFC 8707)")
	}

	if len(params.State) > maxClientMetadataLength || len(params.Scope) > maxClientMetadataLength || len(params.Resource) > maxClientMetadataLength || len(params.CodeChallenge) > 256 {
		return nil, nil, fmt.Errorf("authorization request parameter is too long")
	}

	client, err := m.clientForAuthorizeRequest(params, persistLazyClient)
	if err != nil {
		return nil, nil, err
	}
	if !m.clientRedirectURIsAllowed(client) {
		return nil, nil, ErrInvalidClient
	}
	if !slices.Contains(client.GrantTypes, "authorization_code") || !slices.Contains(client.ResponseTypes, "code") {
		return nil, nil, fmt.Errorf("client is not registered for authorization_code")
	}
	if !redirectURIRegistered(client.RedirectURIs, params.RedirectURI) {
		return nil, nil, fmt.Errorf("redirect_uri is not registered for this client")
	}
	if params.Scope == "" {
		params.Scope = "mcp"
	}

	return params, client, nil
}

func (m *Manager) clientForAuthorizeRequest(params *authorizeParams, persistLazyClient bool) (*clientRecord, error) {
	client, err := m.lookupClient(params.ClientID)
	if err == nil {
		return client, nil
	}
	if !errors.Is(err, ErrInvalidClient) {
		return nil, err
	}
	return m.registerLazyAuthorizeClient(params, persistLazyClient)
}

func (m *Manager) lookupClient(clientID string) (*clientRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(time.Now())

	client, ok := m.data.Clients[clientID]
	if !ok {
		return nil, ErrInvalidClient
	}
	return client, nil
}

func (m *Manager) registerLazyAuthorizeClient(params *authorizeParams, persist bool) (*clientRecord, error) {
	if err := validateClientIDForLazyRegistration(params.ClientID); err != nil {
		return nil, err
	}
	if err := m.validateRedirectURI(params.RedirectURI); err != nil {
		return nil, err
	}
	// An unknown client_id is otherwise taken at its word, together with
	// whatever redirect URI the request names. By default that is limited to
	// redirect origins the operator listed; everyone else registers first.
	switch m.lazyClientRegistrationMode() {
	case "open":
	case "allowlist":
		parsed, err := url.Parse(params.RedirectURI)
		if err != nil || !m.redirectOriginAllowed(parsed) {
			return nil, ErrInvalidClient
		}
	default:
		return nil, ErrInvalidClient
	}

	now := time.Now()
	client := &clientRecord{
		ID:                         params.ClientID,
		Name:                       "MCP Client",
		RedirectURIs:               []string{params.RedirectURI},
		GrantTypes:                 []string{"authorization_code", "refresh_token"},
		ResponseTypes:              []string{"code"},
		TokenEndpointAuthMethod:    "client_secret_post",
		Scope:                      defaultIfEmptyString(params.Scope, "mcp"),
		AdoptSecretOnTokenExchange: true,
		RegistrationAccessToken:    randomToken(48),
		CreatedAt:                  now.Unix(),
		UpdatedAt:                  now.Unix(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if existing, ok := m.data.Clients[params.ClientID]; ok {
		return existing, nil
	}
	if !persist {
		return client, nil
	}
	if err := m.makeRoomForClientLocked(now); err != nil {
		return nil, err
	}
	m.data.Clients[client.ID] = client
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	log.Printf("oauth lazy client accepted client_id=%s redirect_uri=%q auth_method=%s", client.ID, params.RedirectURI, client.TokenEndpointAuthMethod)
	return client, nil
}

func (m *Manager) createAuthorizationCode(userID string, params *authorizeParams) (string, error) {
	now := time.Now()
	code := randomToken(32)
	record := &authCodeRecord{
		ClientID:            params.ClientID,
		UserID:              userID,
		RedirectURI:         params.RedirectURI,
		Scope:               params.Scope,
		Resource:            params.Resource,
		CodeChallenge:       params.CodeChallenge,
		CodeChallengeMethod: params.CodeChallengeMethod,
		ExpiresAt:           now.Add(m.cfg.AuthorizationCodeTTL).Unix(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	m.data.AuthCodes[tokenKey(code)] = record
	return code, m.saveLocked()
}

func (m *Manager) handleAuthorizationCodeExchange(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, clientAuthMethod, err := tokenRequestClientCredentials(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	codeVerifier := strings.TrimSpace(r.FormValue("code_verifier"))
	resource := strings.TrimSpace(r.FormValue("resource"))

	if clientID == "" || code == "" || redirectURI == "" || codeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id, code, redirect_uri and code_verifier are required")
		return
	}

	response, err := m.exchangeAuthorizationCode(clientID, clientSecret, clientAuthMethod, code, redirectURI, codeVerifier, resource)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidClient):
			writeInvalidClientError(w, r, err.Error())
		case errors.Is(err, ErrInvalidGrant), errors.Is(err, ErrTokenExpired):
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		default:
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, response)
}

func (m *Manager) exchangeAuthorizationCode(clientID, clientSecret, clientAuthMethod, code, redirectURI, codeVerifier, resource string) (*tokenResponse, error) {
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	client, ok := m.data.Clients[clientID]
	if !ok {
		return nil, ErrInvalidClient
	}
	if client.AdoptSecretOnTokenExchange && client.Secret == "" && clientSecret != "" && clientAuthMethod == client.TokenEndpointAuthMethod {
		client.Secret = clientSecret
		client.AdoptSecretOnTokenExchange = false
		client.UpdatedAt = now.Unix()
		log.Printf("oauth lazy client secret bound client_id=%s auth_method=%s", client.ID, client.TokenEndpointAuthMethod)
	}
	if !clientSecretValid(client, clientSecret, clientAuthMethod) {
		return nil, ErrInvalidClient
	}
	if !m.clientRedirectURIsAllowed(client) {
		return nil, ErrInvalidClient
	}
	if !slices.Contains(client.GrantTypes, "authorization_code") {
		return nil, ErrInvalidGrant
	}
	codeKey := tokenKey(code)
	record, ok := m.data.AuthCodes[codeKey]
	if !ok {
		return nil, ErrInvalidGrant
	}
	if record.ExpiresAt <= now.Unix() {
		delete(m.data.AuthCodes, codeKey)
		_ = m.saveLocked()
		return nil, ErrTokenExpired
	}
	if record.ClientID != client.ID || record.RedirectURI != redirectURI {
		return nil, ErrInvalidGrant
	}
	if m.unboundGrantRefused(record.Resource) {
		// Issued before tokens were bound to one MCP server. Its tokens would
		// be refused on every route, so the client signs in again instead.
		delete(m.data.AuthCodes, codeKey)
		_ = m.saveLocked()
		return nil, ErrInvalidGrant
	}
	if !m.tokenRequestResourceMatches(resource, record.Resource) {
		return nil, ErrInvalidGrant
	}
	if !validatePKCE(record.CodeChallenge, codeVerifier) {
		return nil, ErrInvalidGrant
	}
	if record.UsedAt > 0 {
		// A code is good for one exchange. A second valid one means the code
		// and its verifier leaked, so the tokens the first exchange produced
		// are withdrawn as well. This comes after the checks above on
		// purpose: someone who only holds a used code, without the client and
		// the verifier it belongs to, must not be able to end the login.
		revoked := m.revokeGrantLocked(record.UserID, record.ClientID, record.GrantID, record.Resource)
		delete(m.data.AuthCodes, codeKey)
		log.Printf("oauth authorization code replayed client_id=%s user_id=%s revoked_tokens=%d", record.ClientID, record.UserID, revoked)
		_ = m.saveAndNotifyLocked()
		return nil, ErrInvalidGrant
	}

	grantID := randomToken(16)
	record.UsedAt = now.Unix()
	record.GrantID = grantID
	tokenSet := m.issueTokenSetLocked(now, record.UserID, client.ID, grantID, record.Scope, record.Resource)
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return tokenSet, nil
}

func (m *Manager) handleRefreshTokenExchange(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, clientAuthMethod, err := tokenRequestClientCredentials(r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	refreshToken := strings.TrimSpace(r.FormValue("refresh_token"))
	resource := strings.TrimSpace(r.FormValue("resource"))

	if clientID == "" || refreshToken == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id and refresh_token are required")
		return
	}

	response, err := m.refreshToken(clientID, clientSecret, clientAuthMethod, refreshToken, resource)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidClient):
			writeInvalidClientError(w, r, err.Error())
		case errors.Is(err, ErrInvalidGrant), errors.Is(err, ErrTokenExpired):
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		default:
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, response)
}

func (m *Manager) refreshToken(clientID, clientSecret, clientAuthMethod, refreshToken, resource string) (*tokenResponse, error) {
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	client, ok := m.data.Clients[clientID]
	if !ok {
		return nil, ErrInvalidClient
	}
	if !clientSecretValid(client, clientSecret, clientAuthMethod) {
		return nil, ErrInvalidClient
	}
	if !m.clientRedirectURIsAllowed(client) {
		return nil, ErrInvalidClient
	}
	if !slices.Contains(client.GrantTypes, "refresh_token") {
		return nil, ErrInvalidGrant
	}
	refreshKey := tokenKey(refreshToken)
	record, ok := m.data.RefreshTokens[refreshKey]
	if !ok {
		return nil, ErrInvalidGrant
	}
	if record.ClientID != client.ID {
		return nil, ErrInvalidGrant
	}
	if record.RotatedAt > 0 && !m.refreshReuseAllowed(record, now) {
		// The token was already exchanged and its grace period is over. The
		// gateway cannot tell whether the thief or the owner is asking, so
		// the whole login is ended and the client has to sign in again.
		revoked := m.revokeGrantLocked(record.UserID, record.ClientID, record.GrantID, record.Resource)
		log.Printf("oauth refresh token reuse detected client_id=%s user_id=%s revoked_tokens=%d", record.ClientID, record.UserID, revoked)
		_ = m.saveAndNotifyLocked()
		return nil, ErrInvalidGrant
	}
	if record.ExpiresAt <= now.Unix() {
		delete(m.data.RefreshTokens, refreshKey)
		_ = m.saveLocked()
		return nil, ErrTokenExpired
	}
	if record.ClientID != client.ID {
		return nil, ErrInvalidGrant
	}
	if m.unboundGrantRefused(record.Resource) {
		// A refresh token from before tokens were bound to one MCP server.
		// Exchanging it would only yield access tokens that every route
		// refuses, and the client would loop between 401 and refresh. Ending
		// the login makes it sign in again and pick up a bound token.
		revoked := m.revokeGrantLocked(record.UserID, record.ClientID, record.GrantID, record.Resource)
		log.Printf("oauth unbound refresh token refused client_id=%s user_id=%s revoked_tokens=%d", record.ClientID, record.UserID, revoked)
		_ = m.saveAndNotifyLocked()
		return nil, ErrInvalidGrant
	}
	if !m.tokenRequestResourceMatches(resource, record.Resource) {
		return nil, ErrInvalidGrant
	}

	// The rotated token stays in the store. Within the grace period a second
	// process sharing this login can still refresh with it (the period is not
	// extended on reuse); after that it only serves to detect reuse.
	if record.RotatedAt == 0 {
		record.RotatedAt = now.Unix()
	}
	// Legacy tokens without a grant ID keep an empty one; their sessions are
	// then identified by device, which stays stable across refreshes.
	tokenSet := m.issueTokenSetLocked(now, record.UserID, client.ID, record.GrantID, record.Scope, record.Resource)
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return tokenSet, nil
}

func tokenRequestClientCredentials(r *http.Request) (clientID string, clientSecret string, authMethod string, err error) {
	formClientID := strings.TrimSpace(r.FormValue("client_id"))
	formSecret := strings.TrimSpace(r.FormValue("client_secret"))
	basicClientID, basicSecret, hasBasic := r.BasicAuth()
	if !hasBasic {
		if formSecret != "" {
			return formClientID, formSecret, "client_secret_post", nil
		}
		return formClientID, "", "none", nil
	}

	basicClientID = strings.TrimSpace(basicClientID)
	if formClientID != "" && formClientID != basicClientID {
		return "", "", "", fmt.Errorf("client_id mismatch between form body and basic auth")
	}
	if formSecret != "" {
		return "", "", "", fmt.Errorf("multiple client authentication methods are not allowed")
	}
	return basicClientID, basicSecret, "client_secret_basic", nil
}

func clientSecretValid(client *clientRecord, providedSecret, authMethod string) bool {
	method := strings.TrimSpace(client.TokenEndpointAuthMethod)
	if method == "" {
		method = "none"
	}
	if method == "none" {
		return authMethod == "none" && providedSecret == ""
	}
	if authMethod != method {
		return false
	}
	return client.Secret != "" && subtleConstantTimeEqual(client.Secret, providedSecret)
}

func (m *Manager) issueTokenSetLocked(now time.Time, userID, clientID, grantID, scope, resource string) *tokenResponse {
	accessToken := randomToken(32)
	refreshToken := ""

	m.data.AccessTokens[tokenKey(accessToken)] = &accessTokenRecord{
		ClientID:  clientID,
		GrantID:   grantID,
		UserID:    userID,
		Scope:     scope,
		Resource:  resource,
		ExpiresAt: now.Add(m.cfg.AccessTokenTTL).Unix(),
		IssuedAt:  now.Unix(),
	}

	if client, ok := m.data.Clients[clientID]; !ok || slices.Contains(client.GrantTypes, "refresh_token") {
		refreshToken = randomToken(48)
		m.data.RefreshTokens[tokenKey(refreshToken)] = &refreshTokenRecord{
			ClientID:  clientID,
			GrantID:   grantID,
			UserID:    userID,
			Scope:     scope,
			Resource:  resource,
			ExpiresAt: now.Add(m.cfg.RefreshTokenTTL).Unix(),
			IssuedAt:  now.Unix(),
		}
	}

	return &tokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(m.cfg.AccessTokenTTL.Seconds()),
		RefreshToken: refreshToken,
		Scope:        scope,
	}
}

func (m *Manager) registerUser(email, password string) (*userRecord, error) {
	return m.createUser(email, password, false, true)
}

func (m *Manager) ensureBootstrapUser(email, password string) error {
	email = normalizeEmail(email)
	if email == "" && password == "" {
		return nil
	}
	if email == "" || password == "" {
		return fmt.Errorf("bootstrap email and password must both be configured")
	}
	if !strings.Contains(email, "@") {
		return fmt.Errorf("bootstrap email must be a valid email address")
	}
	if len(password) < 10 {
		return fmt.Errorf("bootstrap password must be at least 10 characters long")
	}

	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	if userID, exists := m.data.EmailIndex[email]; exists {
		if existing, ok := m.data.Users[userID]; ok {
			if !existing.IsAdmin {
				existing.IsAdmin = true
				existing.UpdatedAt = now.Unix()
				return m.saveLocked()
			}
			return nil
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordHashCost())
	if err != nil {
		return fmt.Errorf("failed to hash bootstrap password: %w", err)
	}

	user := &userRecord{
		ID:           randomToken(18),
		Email:        email,
		PasswordHash: string(hash),
		IsAdmin:      true,
		CreatedAt:    now.Unix(),
		UpdatedAt:    now.Unix(),
	}

	m.data.Users[user.ID] = user
	m.data.EmailIndex[email] = user.ID
	return m.saveLocked()
}

func (m *Manager) emailAllowed(email string) bool {
	if len(m.cfg.AllowedEmails) == 0 && len(m.cfg.AllowedEmailDomains) == 0 {
		return true
	}
	for _, allowed := range m.cfg.AllowedEmails {
		if email == strings.ToLower(strings.TrimSpace(allowed)) {
			return true
		}
	}
	at := strings.LastIndex(email, "@")
	if at == -1 {
		return false
	}
	domain := email[at+1:]
	for _, allowed := range m.cfg.AllowedEmailDomains {
		if domain == strings.ToLower(strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}

func (m *Manager) authenticateUser(email, password string) (*userRecord, error) {
	email = normalizeEmail(email)

	// The password check is slow on purpose. It runs outside the store lock
	// so a burst of logins cannot stall token validation for every MCP
	// request, and it also runs for unknown accounts so the response time
	// does not reveal which emails exist.
	m.mu.Lock()
	m.cleanupLocked(time.Now())
	userID, passwordHash := "", ""
	if id, ok := m.data.EmailIndex[email]; ok {
		if user, ok := m.data.Users[id]; ok {
			userID, passwordHash = id, user.PasswordHash
		}
	}
	m.mu.Unlock()

	if userID == "" {
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash(), []byte(password))
		return nil, ErrNotAuthenticated
	}
	if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)); err != nil {
		return nil, ErrNotAuthenticated
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	user, ok := m.data.Users[userID]
	if !ok || user.PasswordHash != passwordHash {
		// Deleted or password changed while the hash was being checked.
		return nil, ErrNotAuthenticated
	}
	return user, nil
}

var (
	dummyPasswordHashOnce  sync.Once
	dummyPasswordHashValue []byte
)

// dummyPasswordHash is compared against when the account does not exist.
func dummyPasswordHash() []byte {
	dummyPasswordHashOnce.Do(func() {
		hash, err := bcrypt.GenerateFromPassword([]byte(randomToken(24)), passwordHashCost())
		if err != nil {
			panic(err)
		}
		dummyPasswordHashValue = hash
	})
	return dummyPasswordHashValue
}

// changeUserPassword sets a new password and signs the user out everywhere
// except the browser session keepSession, so a stolen session does not
// survive the password change. It also ends every OAuth login of the user
// and, with revokePersonalTokens, the personal tokens.
func (m *Manager) changeUserPassword(userID, currentPassword, newPassword, keepSession string, revokePersonalTokens bool) error {
	if strings.TrimSpace(currentPassword) == "" {
		return fmt.Errorf("current password is required")
	}
	if len(newPassword) < 10 {
		return fmt.Errorf("new password must be at least 10 characters long")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), passwordHashCost())
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	user, ok := m.data.Users[userID]
	if !ok {
		return ErrNotAuthenticated
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(currentPassword)); err != nil {
		return fmt.Errorf("current password is incorrect")
	}
	user.PasswordHash = string(hash)
	user.UpdatedAt = now.Unix()
	m.deleteUserSessionsLocked(userID, keepSession)
	m.revokeUserCredentialsLocked(userID, revokePersonalTokens)
	return m.saveAndNotifyLocked()
}

// revokeUserCredentialsLocked ends every OAuth login of a user (codes, access
// and refresh tokens) and, with personalTokens, the personal tokens too. A
// new password must not leave credentials alive that were obtained with the
// old one.
func (m *Manager) revokeUserCredentialsLocked(userID string, personalTokens bool) {
	for code, record := range m.data.AuthCodes {
		if record.UserID == userID {
			delete(m.data.AuthCodes, code)
		}
	}
	for token, record := range m.data.AccessTokens {
		if record.UserID == userID {
			delete(m.data.AccessTokens, token)
		}
	}
	for token, record := range m.data.RefreshTokens {
		if record.UserID == userID {
			delete(m.data.RefreshTokens, token)
		}
	}
	if !personalTokens {
		return
	}
	for id, record := range m.data.PersonalTokens {
		if record.UserID == userID {
			delete(m.data.PersonalTokens, id)
		}
	}
}

// deleteUserSessionsLocked ends the user's browser sessions except
// keepSession. Logins that are between the password and the second step,
// and a factor setup that is not confirmed yet, end with them: they were
// started with credentials that the caller is just replacing or revoking.
func (m *Manager) deleteUserSessionsLocked(userID, keepSession string) {
	keepKey := ""
	if keepSession != "" {
		keepKey = tokenKey(keepSession)
	}
	for key, session := range m.data.Sessions {
		if session.UserID == userID && key != keepKey {
			delete(m.data.Sessions, key)
		}
	}
	for token, pending := range m.pendingLogins {
		if pending.UserID == userID {
			delete(m.pendingLogins, token)
		}
	}
	m.deleteUserEnrollmentsLocked(userID)
	m.deleteUserCeremoniesLocked(userID)
}

func (m *Manager) startSession(w http.ResponseWriter, r *http.Request, userID string) error {
	return m.startSessionWithSecondFactor(w, r, userID, time.Time{})
}

// startSessionWithSecondFactor starts a session and notes when it passed
// the second-factor check; the zero time means it did not.
func (m *Manager) startSessionWithSecondFactor(w http.ResponseWriter, r *http.Request, userID string, secondFactorAt time.Time) error {
	now := time.Now()
	token := randomToken(32)
	session := &sessionRecord{
		UserID:    userID,
		CreatedAt: now.Unix(),
	}
	if !secondFactorAt.IsZero() {
		session.SecondFactorAt = secondFactorAt.Unix()
	}

	m.mu.Lock()
	m.cleanupLocked(now)
	ttl := m.cfg.SessionTTL
	if user, ok := m.data.Users[userID]; ok && user.IsAdmin {
		ttl = m.adminSessionTTL()
	}
	session.ExpiresAt = now.Add(ttl).Unix()
	m.data.Sessions[tokenKey(token)] = session
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}

	m.dropLegacySessionCookie(w, r)
	http.SetCookie(w, &http.Cookie{
		Name:     m.sessionCookieNameFor(r),
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(session.ExpiresAt, 0),
	})
	return nil
}

// sessionStart is when a session began. Sessions from before CreatedAt
// existed all got the full SessionTTL, so their start follows from the end.
func (m *Manager) sessionStart(session *sessionRecord) time.Time {
	if session.CreatedAt > 0 {
		return time.Unix(session.CreatedAt, 0)
	}
	return time.Unix(session.ExpiresAt, 0).Add(-m.cfg.SessionTTL)
}

// adminSessionTTL is the session lifetime of an admin: AdminSessionTTL
// where it is set and shorter than SessionTTL, otherwise SessionTTL.
func (m *Manager) adminSessionTTL() time.Duration {
	if m.cfg.AdminSessionTTL > 0 && m.cfg.AdminSessionTTL < m.cfg.SessionTTL {
		return m.cfg.AdminSessionTTL
	}
	return m.cfg.SessionTTL
}

// sessionCookieNameFor returns the session cookie name. Over HTTPS it
// carries the __Host- prefix: browsers then only accept it from this exact
// host, with Secure and Path=/, so a sibling subdomain cannot plant a
// session cookie of its own choosing.
func (m *Manager) sessionCookieNameFor(r *http.Request) string {
	if m.cookieSecure(r) {
		return "__Host-" + sessionCookieName
	}
	return sessionCookieName
}

// sessionToken returns the session token the request carries, or "".
func (m *Manager) sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(m.sessionCookieNameFor(r))
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (m *Manager) expireSessionCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// dropLegacySessionCookie removes the session cookie without the __Host-
// prefix that browsers still hold from before the prefix. The gateway no
// longer reads it over HTTPS; its session ends here as well.
func (m *Manager) dropLegacySessionCookie(w http.ResponseWriter, r *http.Request) {
	if !m.cookieSecure(r) {
		return
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return
	}
	if cookie.Value != "" {
		_ = m.deleteSession(cookie.Value)
	}
	m.expireSessionCookie(w, r, sessionCookieName)
}

func (m *Manager) deleteSession(token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data.Sessions, tokenKey(token))
	return m.saveLocked()
}

func (m *Manager) identityFromSession(r *http.Request) (*Identity, error) {
	token := m.sessionToken(r)
	if token == "" {
		return nil, ErrNotAuthenticated
	}

	key := tokenKey(token)
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	session, ok := m.data.Sessions[key]
	if !ok {
		return nil, ErrNotAuthenticated
	}
	if session.ExpiresAt <= now.Unix() {
		delete(m.data.Sessions, key)
		_ = m.saveLocked()
		return nil, ErrNotAuthenticated
	}
	user, ok := m.data.Users[session.UserID]
	if !ok {
		return nil, ErrNotAuthenticated
	}
	// An admin's session ends after the shorter admin lifetime, also when
	// the account became admin after the session started.
	if user.IsAdmin && !now.Before(m.sessionStart(session).Add(m.adminSessionTTL())) {
		delete(m.data.Sessions, key)
		_ = m.saveLocked()
		return nil, ErrNotAuthenticated
	}
	// A session only counts if it went through the second step whenever
	// the account has a factor, and an account that must have a factor
	// and has none gets no session at all. Both cases lead back to the
	// login, which asks for the code or starts the setup.
	if user.hasSecondFactor() && session.SecondFactorAt == 0 {
		return nil, ErrNotAuthenticated
	}
	if !user.hasSecondFactor() && m.secondFactorRequiredLocked(user) {
		return nil, ErrNotAuthenticated
	}
	identity := m.identityForUserLocked(user)
	identity.CredentialKind = CredentialWebSession
	return identity, nil
}

// SetChangeListener registers fn to run whenever users, groups, admin
// rights or credentials change in a way that can revoke access. fn runs on
// its own goroutine, after the change was saved.
func (m *Manager) SetChangeListener(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.changeListener = fn
}

func (m *Manager) saveAndNotifyLocked() error {
	if err := m.saveLocked(); err != nil {
		return err
	}
	if listener := m.changeListener; listener != nil {
		go listener()
	}
	return nil
}

// RevalidateIdentity reports whether the user and the credential behind
// identity are still valid, and returns the user's current identity (admin
// flag and groups may have changed) with the same credential.
func (m *Manager) RevalidateIdentity(identity *Identity) (*Identity, bool) {
	if identity == nil {
		return nil, false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	user, ok := m.data.Users[identity.UserID]
	if !ok {
		return nil, false
	}
	if !m.credentialActiveLocked(identity, now) {
		return nil, false
	}
	fresh := m.identityForUserLocked(user)
	fresh.CredentialKind = identity.CredentialKind
	fresh.CredentialID = identity.CredentialID
	fresh.ClientID = identity.ClientID
	fresh.DeviceID = identity.DeviceID
	return fresh, true
}

func (m *Manager) credentialActiveLocked(identity *Identity, now time.Time) bool {
	nowUnix := now.Unix()
	switch identity.CredentialKind {
	case CredentialPersonalToken:
		record, ok := m.data.PersonalTokens[identity.CredentialID]
		return ok && record.UserID == identity.UserID && (record.ExpiresAt == 0 || record.ExpiresAt > nowUnix)
	case CredentialOAuth:
		if m.clientRefusedLocked(identity.ClientID) {
			return false
		}
		matches := func(userID, clientID, grantID, resource string) bool {
			if userID != identity.UserID {
				return false
			}
			return oauthCredentialID(grantID, grantDeviceID(userID, clientID, resource)) == identity.CredentialID
		}
		for _, record := range m.data.AccessTokens {
			if record.ExpiresAt > nowUnix && matches(record.UserID, record.ClientID, record.GrantID, record.Resource) {
				return true
			}
		}
		for _, record := range m.data.RefreshTokens {
			if record.ExpiresAt > nowUnix && m.refreshReuseAllowed(record, now) && matches(record.UserID, record.ClientID, record.GrantID, record.Resource) {
				return true
			}
		}
		return false
	default:
		// Browser sessions and identities without a credential are checked
		// on every request; there is nothing more to revoke here.
		return true
	}
}

// DeriveKey returns a 32-byte key for label derived from the master key, so
// other components never need the master key itself.
func (m *Manager) DeriveKey(label string) []byte {
	mac := hmac.New(sha256.New, m.cfg.MasterKey)
	mac.Write([]byte("mcp-oauth-gateway/" + label))
	return mac.Sum(nil)
}

// revokeGrantLocked removes every access and refresh token of one login and
// returns how many were removed. Tokens from before grant IDs existed are
// matched by user, client and resource instead.
func (m *Manager) revokeGrantLocked(userID, clientID, grantID, resource string) int {
	matches := func(recUser, recClient, recGrant, recResource string) bool {
		if recUser != userID || recClient != clientID {
			return false
		}
		if grantID != "" {
			return recGrant == grantID
		}
		return recGrant == "" && normalizeResource(recResource) == normalizeResource(resource)
	}
	removed := 0
	for token, record := range m.data.AccessTokens {
		if matches(record.UserID, record.ClientID, record.GrantID, record.Resource) {
			delete(m.data.AccessTokens, token)
			removed++
		}
	}
	for token, record := range m.data.RefreshTokens {
		if matches(record.UserID, record.ClientID, record.GrantID, record.Resource) {
			delete(m.data.RefreshTokens, token)
			removed++
		}
	}
	return removed
}

func (m *Manager) refreshReuseAllowed(record *refreshTokenRecord, now time.Time) bool {
	if record.RotatedAt == 0 {
		return true
	}
	return m.cfg.RefreshTokenReuseGrace > 0 && now.Before(time.Unix(record.RotatedAt, 0).Add(m.cfg.RefreshTokenReuseGrace))
}

// oauthCredentialID returns the grant ID, or for tokens issued before grant
// IDs existed a stable ID derived from the device.
func oauthCredentialID(grantID, deviceID string) string {
	if grantID != "" {
		return grantID
	}
	return "device:" + deviceID
}

func (m *Manager) identityForUserLocked(user *userRecord) *Identity {
	groupIDs := filterExistingGroupIDs(user.GroupIDs, m.data.Groups)
	return &Identity{
		UserID:     user.ID,
		Email:      user.Email,
		IsAdmin:    user.IsAdmin,
		GroupIDs:   groupIDs,
		GroupNames: m.groupNamesLocked(groupIDs),
	}
}

func (m *Manager) checkResourceAccess(identity *Identity, resource string) error {
	if strings.TrimSpace(resource) == "" {
		return nil
	}
	m.mu.Lock()
	checker := m.resourceAccessChecker
	m.mu.Unlock()
	if checker == nil {
		return nil
	}
	return checker(identity, resource)
}

func (m *Manager) validateRedirectURI(raw string) error {
	if len(raw) > maxClientMetadataLength {
		return fmt.Errorf("redirect_uri is too long")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("invalid redirect_uri: %s", raw)
	}
	if parsed.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect_uri must not contain a fragment")
	}
	if parsed.User != nil {
		return fmt.Errorf("redirect_uri must not contain user information")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()) {
		return nil
	}
	if parsed.Scheme == "http" && m.redirectOriginAllowed(parsed) {
		return nil
	}
	return fmt.Errorf("redirect_uri must use https or localhost http")
}

// clientRedirectURIsAllowed reports whether every redirect URI a stored
// client registered still meets the redirect rules. The rules are checked at
// registration, but they depend on configuration that can change later: when
// the operator removes an origin from MCP_GATEWAY_ALLOWED_REDIRECT_ORIGINS, a
// client that registered a plain-HTTP redirect under it must stop working
// too. Such a client is answered like an unknown one (invalid_client) at
// /authorize and /token, which makes clients such as Open WebUI register
// again with their current redirect URI. It only reads the configuration, so
// it may be called with or without the store lock.
func (m *Manager) clientRedirectURIsAllowed(client *clientRecord) bool {
	if client == nil {
		return false
	}
	for _, redirectURI := range client.RedirectURIs {
		if err := m.validateRedirectURI(redirectURI); err != nil {
			return false
		}
	}
	return true
}

// clientRefusedLocked reports whether clientID names a stored client whose
// redirect URIs no longer meet the redirect rules. Access tokens of such a
// client stop working at once instead of running until they expire. A token
// whose client record is gone is not judged here.
func (m *Manager) clientRefusedLocked(clientID string) bool {
	client, ok := m.data.Clients[clientID]
	return ok && !m.clientRedirectURIsAllowed(client)
}

func (m *Manager) redirectOriginAllowed(parsed *url.URL) bool {
	if parsed == nil {
		return false
	}
	origin := parsed.Scheme + "://" + parsed.Host
	for _, allowed := range m.cfg.AllowedRedirectOrigins {
		if strings.EqualFold(strings.TrimRight(allowed, "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}
	return false
}

// redirectDisplayHost is the host the authorization code is sent to, shown
// on the consent page so the user can spot a client they did not start.
func redirectDisplayHost(redirectURI string) string {
	parsed, err := url.Parse(redirectURI)
	if err != nil || parsed.Host == "" {
		return redirectURI
	}
	return parsed.Host
}

func redirectIsLoopback(redirectURI string) bool {
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	return isLoopbackHost(parsed.Hostname())
}

func isLoopbackHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// redirectURIRegistered compares a requested redirect URI with the registered
// ones. The match is exact, except that a plain-HTTP loopback redirect may
// use any port: native apps listen on a port the system picks at run time
// (OAuth 2.1 section 2.3.1, RFC 8252 section 7.3).
func redirectURIRegistered(registered []string, requested string) bool {
	if slices.Contains(registered, requested) {
		return true
	}
	want, err := url.Parse(requested)
	if err != nil || want.Scheme != "http" || !isLoopbackHost(want.Hostname()) || want.User != nil || want.Fragment != "" {
		return false
	}
	for _, candidate := range registered {
		have, err := url.Parse(candidate)
		if err != nil || have.Scheme != "http" || !isLoopbackHost(have.Hostname()) {
			continue
		}
		if have.Hostname() == want.Hostname() && have.EscapedPath() == want.EscapedPath() && have.RawQuery == want.RawQuery {
			return true
		}
	}
	return false
}

func validateAbsoluteResource(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("resource must be an absolute URL")
	}
	return nil
}

func normalizeResource(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	parsed.Fragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return strings.TrimRight(parsed.String(), "/")
}

func validatePKCE(codeChallenge, verifier string) bool {
	sum := sha256.Sum256([]byte(verifier))
	calculated := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtleConstantTimeEqual(calculated, codeChallenge)
}

func subtleConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func encrypt(key, plaintext []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}

	return nonce, gcm.Seal(nil, nonce, plaintext, nil), nil
}

func decrypt(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func randomToken(numBytes int) string {
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func hashPersonalAccessToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func defaultIfEmptyString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func (m *Manager) ensureCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	name := m.csrfCookieNameFor(r)
	if cookie, err := r.Cookie(name); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return cookie.Value
	}

	token := randomToken(18)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		HttpOnly: false,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
	return token
}

// csrfCookieNameFor returns the CSRF cookie name. Over HTTPS it carries the
// __Host- prefix: browsers then only accept it from this exact host, so a
// sibling subdomain cannot plant its own token.
func (m *Manager) csrfCookieNameFor(r *http.Request) string {
	if m.cookieSecure(r) {
		return "__Host-" + csrfCookieName
	}
	return csrfCookieName
}

func (m *Manager) validateCSRFCookie(r *http.Request) bool {
	if !m.requestFromOwnOrigin(r) {
		return false
	}
	cookie, err := r.Cookie(m.csrfCookieNameFor(r))
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return false
	}
	formToken := strings.TrimSpace(r.FormValue("csrf_token"))
	return subtleConstantTimeEqual(cookie.Value, formToken)
}

// requestFromOwnOrigin rejects form posts that a browser marks as coming
// from another site. The CSRF cookie alone is a double-submit token: a
// sibling subdomain that can set cookies for the parent domain could plant
// its own token, so the browser's own origin signals are checked as well.
// Requests without these headers (non-browser clients) are left to the
// token check.
//
// Sec-Fetch-Site decides when the browser sends it. The gateway's pages set
// "Referrer-Policy: no-referrer", and under that policy browsers send
// "Origin: null" with form posts, also for same-origin ones. So a null
// Origin says nothing about where the form came from: with
// "Sec-Fetch-Site: same-origin" it is the gateway's own form, and without
// Sec-Fetch-Site (older browsers, plain HTTP on a LAN address) it is
// treated like a missing Origin.
func (m *Manager) requestFromOwnOrigin(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "cross-site", "same-site":
		return false
	case "same-origin", "none":
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || strings.EqualFold(origin, "null") {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	// The gateway may be reached under its public URL or directly, e.g. on
	// a LAN address; both are its own origin.
	if strings.EqualFold(parsed.Host, r.Host) {
		return true
	}
	if base := strings.TrimSpace(m.cfg.PublicBaseURL); base != "" {
		if baseURL, err := url.Parse(base); err == nil && strings.EqualFold(parsed.Scheme, baseURL.Scheme) && strings.EqualFold(parsed.Host, baseURL.Host) {
			return true
		}
	}
	return false
}

// cookieSecure reports whether cookies get the Secure flag. Behind an HTTPS
// public URL they always do, whatever a forwarding header claims. The one
// exception is a request that reached the gateway directly over plain HTTP
// under another host, e.g. http://nas:40013 on the LAN: a Secure cookie
// would never be sent back there and would lock such direct access out.
func (m *Manager) cookieSecure(r *http.Request) bool {
	if requestIsSecure(r) {
		return true
	}
	base := strings.TrimSpace(m.cfg.PublicBaseURL)
	if !strings.HasPrefix(strings.ToLower(base), "https://") {
		return false
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return false
	}
	return strings.EqualFold(baseURL.Host, r.Host)
}

func sanitizeNext(next string) string {
	next = strings.TrimSpace(next)
	if next == "" {
		return ""
	}
	// Only same-site paths: browsers read "//host" and "/\\host" as another
	// host, which would turn the login into an open redirect.
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return ""
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.User != nil {
		return ""
	}
	return next
}

func buildOAuthCodeRedirectURL(redirectURI, issuer, code, state string) (string, error) {
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	query.Set("code", code)
	if state != "" {
		query.Set("state", state)
	}
	// RFC 9207: lets a client that talks to several authorization servers
	// tell which one answered.
	query.Set("iss", issuer)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func buildOAuthErrorRedirectURL(redirectURI, issuer, errCode, state string) (string, error) {
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	query.Set("error", errCode)
	if state != "" {
		query.Set("state", state)
	}
	query.Set("iss", issuer)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func completeBrowserRedirect(w http.ResponseWriter, targetURL, title string) {
	renderRedirectHTML(w, title, targetURL)
}

func writeOAuthError(w http.ResponseWriter, status int, errCode, description string) {
	writeJSON(w, status, map[string]any{
		"error":             errCode,
		"error_description": description,
	})
}

func writeInvalidClientError(w http.ResponseWriter, r *http.Request, description string) {
	if strings.HasPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Basic ") {
		w.Header().Set("WWW-Authenticate", `Basic realm="mcp-oauth-gateway"`)
	}
	writeOAuthError(w, http.StatusUnauthorized, "invalid_client", description)
}

func writeAuthorizationRequestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidClient):
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "invalid client")
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

func registrationAccessTokenFromHeader(header string) (string, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", ErrInvalidToken
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", ErrInvalidToken
	}
	return parts[1], nil
}

func writeRegistrationAccessError(w http.ResponseWriter, err error) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-oauth-gateway", error="invalid_token"`)
	writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid registration access token")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func renderHTML(w http.ResponseWriter, tmpl string, data map[string]any) {
	renderHTMLStatus(w, http.StatusOK, tmpl, data)
}

func renderHTMLStatus(w http.ResponseWriter, status int, tmpl string, data map[string]any) {
	t := template.Must(template.New("page").Parse(layoutTemplate + tmpl))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", webui.HTMLCacheControl)
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	policy := "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; form-action 'self'; base-uri 'none'; img-src 'self' data:; frame-ancestors 'none'"
	if enabled, _ := data["PasskeyScript"].(bool); enabled {
		// Passkey pages load one script file from the gateway and talk to
		// the gateway from it. Inline scripts stay forbidden.
		policy += "; script-src 'self'; connect-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", policy)
	w.WriteHeader(status)
	_ = t.Execute(w, data)
}

func renderRedirectHTML(w http.ResponseWriter, title, targetURL string) {
	t := template.Must(template.New("redirect").Parse(redirectTemplate))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", webui.HTMLCacheControl)
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; navigate-to 'self' *")
	_ = t.Execute(w, map[string]any{
		"Title":         title,
		"TargetURL":     template.URL(targetURL),
		"TargetURLJS":   template.JS(jsStringLiteral(targetURL)),
		"TargetDisplay": targetURL,
	})
}

// jsStringLiteral encodes value as a JavaScript string that is safe inside
// an inline script: encoding/json escapes <, > and & so the value cannot
// close the script element.
func jsStringLiteral(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return `""`
	}
	return string(encoded)
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

const layoutTemplate = `
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}}</title>
  ` + webui.GoogleFonts + `
  ` + webui.Style + `
</head>
<body>
  <div class="auth-shell">
    <div class="auth-side">
      <a class="wordmark" href="/"><span class="mark">GW</span> {{.Title}}</a>
      <blockquote>&bdquo;Ein Zugang, klare Scopes, volle Kontrolle &uuml;ber jeden MCP-Server.&ldquo;</blockquote>
      <div class="foot mono">OAuth 2.1 &middot; Dynamic Client Registration</div>
    </div>
    <div class="auth-main">
      <div class="auth-card">
        {{template "body" .}}
      </div>
    </div>
  </div>
{{if .PasskeyScript}}<script src="/account/passkey.js" defer></script>{{end}}
</body>
</html>
`

const registerTemplate = `
{{define "body"}}
<div>
  <h1>Konto erstellen</h1>
  <p class="muted" style="margin-top:.3rem;">Registriere dich f&uuml;r den gemeinsamen MCP OAuth Gateway.</p>
</div>
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
<form method="post" action="/account/register" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="next" value="{{.Next}}">
  <div class="field" style="margin-top:0;">
    <label for="email">E-Mail</label>
    <input id="email" name="email" type="email" value="{{.Email}}" required autocomplete="email">
  </div>
  <div class="field">
    <label for="password">Passwort</label>
    <input id="password" name="password" type="password" required minlength="10" autocomplete="new-password">
  </div>
  <button type="submit" class="btn btn-primary" style="justify-content:center; margin-top:.4rem;">Konto erstellen</button>
</form>
<p class="muted">Bereits registriert? <a href="/account/login{{if .Next}}?next={{.Next}}{{end}}">Anmelden</a></p>
{{end}}
`

const loginTemplate = `
{{define "body"}}
<div>
  <h1>Willkommen zur&uuml;ck</h1>
  <p class="muted" style="margin-top:.3rem;">Melde dich an, um MCP-Clients f&uuml;r gesch&uuml;tzte Server zu autorisieren.</p>
</div>
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
<form method="post" action="/account/login" class="stack-sm">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="next" value="{{.Next}}">
  <div class="field" style="margin-top:0;">
    <label for="email">E-Mail</label>
    <input id="email" name="email" type="email" value="{{.Email}}" required autocomplete="email">
  </div>
  <div class="field">
    <label for="password">Passwort</label>
    <input id="password" name="password" type="password" required autocomplete="current-password">
  </div>
  <button type="submit" class="btn btn-primary" style="justify-content:center; margin-top:.4rem;">Anmelden</button>
</form>
{{if .Next}}<p class="hint">Nach der Anmeldung geht es automatisch mit der ausstehenden Autorisierung weiter.</p>{{end}}
{{end}}
`

const accountTemplate = `
{{define "body"}}
<div>
  <h1>Dein Account</h1>
  <p class="muted" style="margin-top:.3rem;">Angemeldet als <strong>{{.Email}}</strong></p>
</div>
{{if .Notice}}<div class="callout success">{{.Notice}}</div>{{end}}
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}

<div class="stat-row">
  <div class="stat-tile"><div class="label">Rolle</div><div class="value" style="font-size:1.05rem;">{{if .IsAdmin}}Admin{{else}}Mitglied{{end}}</div></div>
  <div class="stat-tile"><div class="label">Gruppen</div><div class="value" style="font-size:1.05rem;">{{if .GroupNames}}{{range $idx, $name := .GroupNames}}{{if $idx}}, {{end}}{{$name}}{{end}}{{else}}keine{{end}}</div></div>
  <div class="stat-tile"><div class="label">Ger&auml;te</div><div class="value">{{len .Devices}}</div></div>
</div>
<div>
  <div class="fieldset-title" style="margin-top:0;">Zweiter Faktor</div>
  <p class="hint">
    {{if .SecondFactor.Any}}<span class="pill pill-success">aktiv</span> {{if .SecondFactor.Enabled}}Authenticator-App{{end}}{{if and .SecondFactor.Enabled .SecondFactor.Passkeys}} und {{end}}{{if .SecondFactor.Passkeys}}{{len .SecondFactor.Passkeys}} Passkey(s){{end}}, {{.SecondFactor.RecoveryCodesLeft}} Wiederherstellungscodes &uuml;brig.
    {{else}}<span class="pill pill-warning">nicht eingerichtet</span> Die Anmeldung braucht nur das Passwort.{{end}}
    <a href="/account/2fa">{{if .SecondFactor.Any}}Verwalten{{else}}Jetzt einrichten{{end}}</a>
  </p>
</div>
` + passkeyConfirmBlock + `
<div class="cluster">
  <a class="btn btn-ghost btn-sm" href="/">Katalog</a>
  {{if .IsAdmin}}<a class="btn btn-sm" href="/admin">Admin-Dashboard &ouml;ffnen</a>{{end}}
</div>

{{if .Connections}}
<div>
  <div class="fieldset-title" style="margin-top:0;">Verbundene Dienste</div>
  <p class="hint">MCP-Server, bei denen du dich mit einem eigenen Konto beim Dienst anmeldest. Hier meldest du dich auch neu an, wenn eine Verbindung nicht mehr funktioniert.</p>
</div>
<div class="conn-list">
  {{range .Connections}}
    <article class="conn-card">
      <div class="conn-head">
        <div class="rrc-id">
          <h3>{{.DisplayName}}</h3>
          <div class="path">{{.Host}}</div>
        </div>
        <p class="rrc-desc">
          {{if .Connected}}<span class="pill pill-success">Verbunden</span> seit {{.ConnectedAt}}{{if .Account}} mit <strong>{{.Account}}</strong>{{end}}
          {{else}}<span class="pill pill-neutral">Nicht verbunden</span>{{end}}
        </p>
        <div class="conn-actions">
          <a class="btn btn-sm{{if not .Connected}} btn-primary{{end}}" href="{{.ManageURL}}">{{if .Connected}}Neu anmelden / Trennen{{else}}Verbinden{{end}}</a>
        </div>
      </div>
    </article>
  {{end}}
</div>
{{end}}

<div>
  <div class="fieldset-title" style="margin-top:0;">Registrierte Clients / Ger&auml;te</div>
  <p class="hint">Clients, f&uuml;r die du per OAuth Zugriff freigegeben hast. Entfernen widerruft bestehende Tokens.</p>
</div>
{{if .Devices}}
  <div class="table-card">
    <table>
      <tbody>
        {{range .Devices}}
          <tr>
            <td>
              <div class="row-title">{{.ClientName}}</div>
              <div class="row-sub mono">Resource: {{if .Resource}}{{.Resource}}{{else}}gatewayweit{{end}}</div>
              <div class="row-sub">Zuletzt: {{.LastUsedAt.Format "2006-01-02 15:04"}} &middot; Refresh g&uuml;ltig bis {{.RefreshExpiresAt.Format "2006-01-02 15:04"}}</div>
            </td>
            <td style="text-align:right; white-space:nowrap;">
              <form method="post" action="/account/devices/delete">
                <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
                <input type="hidden" name="device_id" value="{{.ID}}">
                <details class="confirm">
                  <summary class="btn btn-sm btn-danger"><span class="confirm-ask">Widerrufen</span><span class="confirm-cancel">Abbrechen</span></summary>
                  <div class="confirm-box">
                    <p>Zugang von <strong>{{.ClientName}}</strong>{{if .Resource}} f&uuml;r <span class="mono" style="word-break:break-all;">{{.Resource}}</span>{{end}} wirklich widerrufen? Alle Tokens dieses Clients werden ung&uuml;ltig. Er muss danach neu autorisiert werden.</p>
                    <button type="submit" class="btn btn-sm btn-danger">Ja, widerrufen</button>
                  </div>
                </details>
              </form>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{else}}
  <p class="hint">Noch keine OAuth-Clients f&uuml;r deinen Account autorisiert.</p>
{{end}}

<div>
  <div class="fieldset-title">OpenAPI / Bearer Tokens</div>
  <p class="hint">F&uuml;r Clients ohne MCP-OAuth-Flow, z.B. OpenAPI-Tools in Open WebUI. Laufen unter deinem Account und beachten weiterhin Allow-/Deny-Regeln.</p>
</div>
{{if .NewBearerToken}}
  <div class="callout success" style="display:block;">
    <strong>Neuer Bearer Token, nur jetzt sichtbar:</strong>
    <div class="mono" style="word-break:break-all; margin-top:.4rem;">{{.NewBearerToken}}</div>
  </div>
{{end}}
<form method="post" action="/account/tokens/create" class="field-grid">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <div class="field" style="margin-top:0;">
    <label for="token_name">Name</label>
    <input id="token_name" name="name" type="text" value="Open WebUI OpenAPI">
  </div>
  <div class="field" style="margin-top:0;">
    <label for="expires_days">G&uuml;ltigkeit in Tagen</label>
    <input id="expires_days" name="expires_days" type="number" min="1" max="3650" value="180">
  </div>
  <div class="full">
    <div class="fieldset-title">Gilt f&uuml;r diese Routen</div>
    {{if .TokenRoutes}}
      <p class="hint">Mindestens eine ausw&auml;hlen. Der Token funktioniert nur auf den gew&auml;hlten Routen.</p>
      {{range .TokenRoutes}}
        <label class="checkbox-row"><input type="checkbox" name="resources" value="{{.URL}}"><span>{{.Name}} <span class="mono row-sub">{{.URL}}</span></span></label>
      {{end}}
    {{else}}
      <p class="hint">Dein Account darf derzeit keine Route nutzen. Ohne Route l&auml;sst sich kein Token erstellen.</p>
    {{end}}
  </div>
  {{if .NeedCode}}
  <div class="field full" style="margin-top:0;">
    <label for="token_second_factor_code">{{.CodeLabel}}</label>
    <input id="token_second_factor_code" name="second_factor_code" type="text" autocomplete="one-time-code"{{if not .NeedPasskey}} required{{end}}>
    <p class="hint">Die letzte Best&auml;tigung mit dem zweiten Faktor liegt mehr als 10 Minuten zur&uuml;ck.</p>
  </div>
  {{end}}
  <div class="full">
    <button type="submit" class="btn btn-sm"{{if not .TokenRoutes}} disabled{{end}}>Bearer Token erstellen</button>
  </div>
</form>
{{if .PersonalTokens}}
  <div class="table-card">
    <table>
      <tbody>
        {{range .PersonalTokens}}
          <tr>
            <td>
              <div class="row-title">{{.Name}}</div>
              {{if .Resources}}
                {{range .Resources}}<div class="row-sub mono" style="word-break:break-all;">{{.}}</div>{{end}}
              {{else if .Resource}}
                <div class="row-sub mono" style="word-break:break-all;">{{.Resource}}</div>
              {{else if $.UnboundRefused}}
                <div class="row-sub"><span class="pill pill-danger">ohne Routen, wird abgelehnt</span> Bitte widerrufen und neu erstellen.</div>
              {{else}}
                <div class="row-sub"><span class="pill pill-warning">alle Routen (alter Token)</span> Bitte durch einen Token mit Routenauswahl ersetzen.</div>
              {{end}}
              <div class="row-sub">Erstellt: {{.CreatedAt.Format "2006-01-02 15:04"}} &middot; G&uuml;ltig bis: {{if .ExpiresAt.IsZero}}ohne Ablauf{{else}}{{.ExpiresAt.Format "2006-01-02 15:04"}}{{end}} &middot; Zuletzt: {{if .LastUsedAt.IsZero}}noch nie{{else}}{{.LastUsedAt.Format "2006-01-02 15:04"}}{{end}}</div>
            </td>
            <td style="text-align:right; white-space:nowrap;">
              <form method="post" action="/account/tokens/delete">
                <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
                <input type="hidden" name="token_id" value="{{.ID}}">
                <details class="confirm">
                  <summary class="btn btn-sm btn-danger"><span class="confirm-ask">Widerrufen</span><span class="confirm-cancel">Abbrechen</span></summary>
                  <div class="confirm-box">
                    <p>Bearer Token <strong>{{.Name}}</strong> wirklich widerrufen? Er ist sofort ung&uuml;ltig und l&auml;sst sich nicht wiederherstellen. Alles, was ihn nutzt, braucht einen neuen Token.</p>
                    <button type="submit" class="btn btn-sm btn-danger">Ja, widerrufen</button>
                  </div>
                </details>
              </form>
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{else}}
  <p class="hint">Noch keine Bearer Tokens erstellt.</p>
{{end}}

<details>
  <summary>Passwort &auml;ndern</summary>
  <p class="hint" style="margin-top:.6rem;">Eine Passwort&auml;nderung meldet alle anderen Browser-Sitzungen ab und widerruft alle verbundenen OAuth-Clients. Sie m&uuml;ssen danach neu autorisiert werden.</p>
  <form method="post" action="/account/password" class="stack-sm" style="margin-top:.8rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <div class="field" style="margin-top:0;">
      <label for="current_password">Aktuelles Passwort</label>
      <input id="current_password" name="current_password" type="password" required autocomplete="current-password">
    </div>
    <div class="field">
      <label for="new_password">Neues Passwort</label>
      <input id="new_password" name="new_password" type="password" minlength="10" required autocomplete="new-password">
    </div>
    <div class="field">
      <label for="confirm_password">Neues Passwort best&auml;tigen</label>
      <input id="confirm_password" name="confirm_password" type="password" minlength="10" required autocomplete="new-password">
    </div>
    {{if .NeedCode}}
    <div class="field">
      <label for="password_second_factor_code">{{.CodeLabel}}</label>
      <input id="password_second_factor_code" name="second_factor_code" type="text" autocomplete="one-time-code"{{if not .NeedPasskey}} required{{end}}>
    </div>
    {{end}}
    <label class="checkbox-row"><input type="checkbox" name="revoke_personal_tokens" value="1" checked><span>Auch alle Bearer Tokens widerrufen (empfohlen, wenn das alte Passwort bekannt geworden sein k&ouml;nnte)</span></label>
    <button type="submit" class="btn btn-sm" style="width:fit-content;">Passwort speichern</button>
  </form>
</details>

<form method="post" action="/account/logout">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <button type="submit" class="btn btn-ghost btn-sm">Abmelden</button>
</form>
{{end}}
`

const authorizeTemplate = `
{{define "body"}}
<div>
  <h1>Zugriff autorisieren</h1>
  <p class="muted" style="margin-top:.3rem;">Angemeldet als {{.Email}}</p>
</div>
<div class="panel">
  <div class="panel-body stack-sm">
    <div><strong>{{.ClientName}}</strong> m&ouml;chte auf folgende Ressource zugreifen:</div>
    {{if .Resource}}<code style="word-break:break-all;">{{.Resource}}</code>{{else if .ResourceOptions}}<div class="hint">Der Client hat keinen MCP-Server genannt. W&auml;hle unten den einen Server, f&uuml;r den dieser Zugang gelten soll.</div>{{else}}<div><strong>Alle MCP-Server dieses Gateways</strong>, die dein Account nutzen darf (gatewayweiter Zugriff).</div>{{end}}
    <div class="hint">Angeforderte Scopes: <code>{{.Scope}}</code></div>
    <div>Der Zugang wird &uuml;bergeben an: <strong class="mono" style="word-break:break-all;">{{.RedirectHost}}</strong>{{if .RedirectIsLocal}} <span class="hint">(Programm auf diesem Ger&auml;t)</span>{{end}}</div>
    <div class="hint mono" style="word-break:break-all;">{{.RedirectURI}}</div>
  </div>
</div>
<div class="callout {{if .RedirectIsLocal}}success{{else}}danger{{end}}" style="display:block;">Gib nur frei, wenn du diese Anmeldung gerade selbst in deinem Client gestartet hast. Der Client-Name oben ist frei w&auml;hlbar und kein Beweis; entscheidend ist das Ziel der &Uuml;bergabe. Kennst du es nicht, lehne ab.</div>
<form method="post" action="/authorize" class="cluster">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="client_id" value="{{.ClientID}}">
  <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
  <input type="hidden" name="response_type" value="{{.ResponseType}}">
  <input type="hidden" name="state" value="{{.State}}">
  <input type="hidden" name="scope" value="{{.ScopeValue}}">
  {{if .ResourceOptions}}<label style="display:block;width:100%;">MCP-Server f&uuml;r diesen Zugang
    <select name="resource" required>
      <option value="" selected disabled>Bitte w&auml;hlen</option>
      {{range .ResourceOptions}}<option value="{{.URL}}">{{.Name}} ({{.URL}})</option>{{end}}
    </select>
  </label>{{else}}<input type="hidden" name="resource" value="{{.ResourceValue}}">{{end}}
  <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
  <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
  <button type="submit" name="action" value="approve" class="btn btn-primary">Freigeben</button>
  <button type="submit" name="action" value="deny" class="btn btn-ghost" formnovalidate>Ablehnen</button>
</form>
{{end}}
`

const redirectTemplate = `
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="referrer" content="no-referrer">
  <title>{{.Title}}</title>
  ` + webui.Style + `
  <script>
    (function () {
      var target = {{.TargetURLJS}};
      try { window.location.replace(target); } catch (e) {}
      try {
        if (window.top && window.top !== window) {
          window.top.location.href = target;
          return;
        }
      } catch (e) {}
      setTimeout(function () {
        try { window.location.href = target; } catch (e) {}
      }, 50);
    }());
  </script>
</head>
<body>
  <div class="page" style="max-width:34rem;">
    <div class="panel">
      <div class="panel-body stack-sm">
        <p>Weiterleitung l&auml;uft&hellip; Falls nichts passiert, <a href="{{.TargetURL}}">hier fortfahren</a>.</p>
        <code style="word-break:break-all;">{{.TargetDisplay}}</code>
      </div>
    </div>
  </div>
</body>
</html>
`
