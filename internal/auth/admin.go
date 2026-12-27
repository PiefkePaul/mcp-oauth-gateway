package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type User struct {
	ID         string
	Email      string
	IsAdmin    bool
	GroupIDs   []string
	GroupNames []string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	// SecondFactorEnabled says whether the account has an authenticator
	// app set up; SecondFactorRequired whether the configuration demands
	// one for it.
	SecondFactorEnabled  bool
	SecondFactorRequired bool
}

type Group struct {
	ID          string
	Name        string
	MemberCount int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type UserDevice struct {
	ID               string
	ClientID         string
	ClientName       string
	Resource         string
	Scope            string
	RedirectURIs     []string
	TokenCount       int
	CreatedAt        time.Time
	LastUsedAt       time.Time
	RefreshExpiresAt time.Time
}

type PersonalAccessToken struct {
	ID       string
	Name     string
	Scope    string
	Resource string
	// Resources are the MCP servers the token is limited to. Empty for a
	// token from before route-bound personal tokens.
	Resources  []string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt time.Time
}

func RouteEnvSecretRef(routeID, name string) string {
	return "route:" + strings.TrimSpace(routeID) + ":env:" + strings.TrimSpace(name)
}

func (m *Manager) EnsureCSRFToken(w http.ResponseWriter, r *http.Request) string {
	return m.ensureCSRFCookie(w, r)
}

func (m *Manager) ValidateCSRF(r *http.Request) bool {
	return m.validateCSRFCookie(r)
}

func (m *Manager) CurrentIdentity(r *http.Request) (*Identity, error) {
	return m.identityFromSession(r)
}

func (m *Manager) SetRouteEnvSecrets(routeID string, values map[string]string) error {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return fmt.Errorf("route id is required")
	}

	normalized := make(map[string]string, len(values))
	for key, value := range values {
		key = strings.TrimSpace(key)
		if key == "" {
			return fmt.Errorf("secret env name is required")
		}
		normalized[key] = value
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(normalized) == 0 {
		record := m.data.RouteSecrets[routeID]
		if record != nil {
			record.Env = nil
			record.UpdatedAt = time.Now().Unix()
			m.deleteEmptyRouteSecretLocked(routeID)
		}
		return m.saveLocked()
	}
	record := m.ensureRouteSecretLocked(routeID)
	record.Env = normalized
	record.UpdatedAt = time.Now().Unix()
	return m.saveLocked()
}

func (m *Manager) RouteEnvSecrets(routeID string) map[string]string {
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil || len(record.Env) == 0 {
		return nil
	}
	out := make(map[string]string, len(record.Env))
	for key, value := range record.Env {
		out[key] = value
	}
	return out
}

func (m *Manager) ResolveRouteEnvSecretRefs(routeID string, refs map[string]string) (map[string]string, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	routeID = strings.TrimSpace(routeID)

	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(refs))
	for envName, ref := range refs {
		refRouteID, secretName, ok := parseRouteEnvSecretRef(ref)
		if !ok {
			return nil, fmt.Errorf("invalid secret ref for %s", envName)
		}
		if refRouteID != routeID {
			return nil, fmt.Errorf("secret ref for %s points to another route", envName)
		}
		record := m.data.RouteSecrets[refRouteID]
		if record == nil {
			return nil, fmt.Errorf("missing secrets for route %q", refRouteID)
		}
		value, exists := record.Env[secretName]
		if !exists {
			return nil, fmt.Errorf("missing secret %q for route %q", secretName, refRouteID)
		}
		out[envName] = value
	}
	return out, nil
}

func (m *Manager) DeleteRouteSecrets(routeID string) error {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data.RouteSecrets[routeID]; !ok {
		return nil
	}
	delete(m.data.RouteSecrets, routeID)
	return m.saveLocked()
}

func (m *Manager) RenameRouteSecrets(oldRouteID, newRouteID string) error {
	oldRouteID = strings.TrimSpace(oldRouteID)
	newRouteID = strings.TrimSpace(newRouteID)
	if oldRouteID == "" || newRouteID == "" || oldRouteID == newRouteID {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	oldRecord := m.data.RouteSecrets[oldRouteID]
	if oldRecord == nil {
		return nil
	}
	newRecord := m.data.RouteSecrets[newRouteID]
	if newRecord == nil {
		m.data.RouteSecrets[newRouteID] = oldRecord
		delete(m.data.RouteSecrets, oldRouteID)
		return m.saveLocked()
	}
	if newRecord.Env == nil {
		newRecord.Env = map[string]string{}
	}
	for key, value := range oldRecord.Env {
		if _, exists := newRecord.Env[key]; !exists {
			newRecord.Env[key] = value
		}
	}
	if strings.TrimSpace(newRecord.UpstreamBearer) == "" {
		newRecord.UpstreamBearer = oldRecord.UpstreamBearer
	}
	if newRecord.UserUpstreamBearers == nil {
		newRecord.UserUpstreamBearers = map[string]string{}
	}
	for userID, value := range oldRecord.UserUpstreamBearers {
		if _, exists := newRecord.UserUpstreamBearers[userID]; !exists {
			newRecord.UserUpstreamBearers[userID] = value
		}
	}
	for name, value := range oldRecord.ForwardHeaders {
		if _, exists := newRecord.ForwardHeaders[name]; !exists {
			if newRecord.ForwardHeaders == nil {
				newRecord.ForwardHeaders = map[string]string{}
			}
			newRecord.ForwardHeaders[name] = value
		}
	}
	if newRecord.UpstreamOAuthClient == nil && len(newRecord.UserUpstreamOAuth) == 0 {
		newRecord.UpstreamOAuthClient = oldRecord.UpstreamOAuthClient
		newRecord.UserUpstreamOAuth = oldRecord.UserUpstreamOAuth
	}
	newRecord.UpdatedAt = time.Now().Unix()
	delete(m.data.RouteSecrets, oldRouteID)
	m.deleteEmptyRouteSecretLocked(newRouteID)
	return m.saveLocked()
}

func (m *Manager) SetRouteUpstreamBearer(routeID, token string) error {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return fmt.Errorf("route id is required")
	}
	token = strings.TrimSpace(token)

	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.ensureRouteSecretLocked(routeID)
	record.UpstreamBearer = token
	record.UpdatedAt = time.Now().Unix()
	m.deleteEmptyRouteSecretLocked(routeID)
	return m.saveLocked()
}

func (m *Manager) SetRouteUserUpstreamBearer(routeID, userID, token string) error {
	routeID = strings.TrimSpace(routeID)
	userID = strings.TrimSpace(userID)
	if routeID == "" {
		return fmt.Errorf("route id is required")
	}
	if userID == "" {
		return fmt.Errorf("user id is required")
	}
	token = strings.TrimSpace(token)

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data.Users[userID]; !ok {
		return fmt.Errorf("user not found")
	}
	record := m.ensureRouteSecretLocked(routeID)
	if token == "" {
		delete(record.UserUpstreamBearers, userID)
	} else {
		if record.UserUpstreamBearers == nil {
			record.UserUpstreamBearers = map[string]string{}
		}
		record.UserUpstreamBearers[userID] = token
	}
	record.UpdatedAt = time.Now().Unix()
	m.deleteEmptyRouteSecretLocked(routeID)
	return m.saveLocked()
}

func (m *Manager) RouteUpstreamBearerConfigured(routeID string) (bool, map[string]bool) {
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		return false, nil
	}
	userConfigured := make(map[string]bool, len(record.UserUpstreamBearers))
	for userID, token := range record.UserUpstreamBearers {
		if strings.TrimSpace(token) != "" {
			userConfigured[userID] = true
		}
	}
	return strings.TrimSpace(record.UpstreamBearer) != "", userConfigured
}

func (m *Manager) ResolveRouteUpstreamBearer(routeID string, identity *Identity) (string, bool) {
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		return "", false
	}
	if identity != nil {
		if token := strings.TrimSpace(record.UserUpstreamBearers[identity.UserID]); token != "" {
			return token, true
		}
	}
	if token := strings.TrimSpace(record.UpstreamBearer); token != "" {
		return token, true
	}
	return "", false
}

// RouteUserUpstreamBearer returns the upstream bearer the user behind
// identity has stored for the route.
func (m *Manager) RouteUserUpstreamBearer(routeID string, identity *Identity) (string, bool) {
	if identity == nil {
		return "", false
	}
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		return "", false
	}
	token := strings.TrimSpace(record.UserUpstreamBearers[identity.UserID])
	return token, token != ""
}

// RouteGlobalUpstreamBearer returns the upstream bearer stored for the
// route itself, the one all users without a bearer of their own share.
func (m *Manager) RouteGlobalUpstreamBearer(routeID string) (string, bool) {
	routeID = strings.TrimSpace(routeID)
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		return "", false
	}
	token := strings.TrimSpace(record.UpstreamBearer)
	return token, token != ""
}

// SyncRouteForwardHeaderSecrets stores the given forward header values for
// a route and drops stored values for headers not named in keep (headers
// that were removed from the route). It only writes when something changes.
func (m *Manager) SyncRouteForwardHeaderSecrets(routeID string, set map[string]string, keep []string) error {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return fmt.Errorf("route id is required")
	}
	kept := make(map[string]bool, len(keep))
	for _, name := range keep {
		kept[name] = true
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[routeID]
	changed := false
	if record != nil {
		for name := range record.ForwardHeaders {
			if _, replaced := set[name]; !replaced && !kept[name] {
				delete(record.ForwardHeaders, name)
				changed = true
			}
		}
	}
	for name, value := range set {
		if record == nil {
			record = m.ensureRouteSecretLocked(routeID)
		}
		if record.ForwardHeaders == nil {
			record.ForwardHeaders = map[string]string{}
		}
		if existing, ok := record.ForwardHeaders[name]; !ok || existing != value {
			record.ForwardHeaders[name] = value
			changed = true
		}
	}
	if !changed {
		return nil
	}
	record.UpdatedAt = time.Now().Unix()
	m.deleteEmptyRouteSecretLocked(routeID)
	return m.saveLocked()
}

// RouteForwardHeaderSecret returns the stored value of a route's forward
// header.
func (m *Manager) RouteForwardHeaderSecret(routeID, name string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.data.RouteSecrets[strings.TrimSpace(routeID)]
	if record == nil {
		return "", false
	}
	value, ok := record.ForwardHeaders[name]
	return value, ok && value != ""
}

func (m *Manager) ensureRouteSecretLocked(routeID string) *routeSecretRecord {
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		record = &routeSecretRecord{}
		m.data.RouteSecrets[routeID] = record
	}
	if record.Env == nil {
		record.Env = map[string]string{}
	}
	if record.UserUpstreamBearers == nil {
		record.UserUpstreamBearers = map[string]string{}
	}
	return record
}

func (m *Manager) deleteEmptyRouteSecretLocked(routeID string) {
	record := m.data.RouteSecrets[routeID]
	if record == nil {
		return
	}
	if len(record.Env) == 0 && strings.TrimSpace(record.UpstreamBearer) == "" && len(record.UserUpstreamBearers) == 0 && len(record.ForwardHeaders) == 0 && record.UpstreamOAuthClient == nil && len(record.UserUpstreamOAuth) == 0 {
		delete(m.data.RouteSecrets, routeID)
	}
}

func parseRouteEnvSecretRef(ref string) (routeID, name string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(ref), ":", 4)
	if len(parts) != 4 || parts[0] != "route" || parts[2] != "env" {
		return "", "", false
	}
	routeID = strings.TrimSpace(parts[1])
	name = strings.TrimSpace(parts[3])
	return routeID, name, routeID != "" && name != ""
}

func (m *Manager) ListUsers() []User {
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	users := make([]User, 0, len(m.data.Users))
	for _, user := range m.data.Users {
		users = append(users, m.userSummaryLocked(user))
	}
	slices.SortFunc(users, func(a, b User) int {
		switch {
		case a.Email < b.Email:
			return -1
		case a.Email > b.Email:
			return 1
		default:
			return 0
		}
	})
	return users
}

func (m *Manager) UserByID(userID string) (User, bool) {
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	user, ok := m.data.Users[userID]
	if !ok {
		return User{}, false
	}
	return m.userSummaryLocked(user), true
}

func (m *Manager) CreateUser(email, password string, isAdmin bool) (*User, error) {
	record, err := m.createUser(email, password, isAdmin, false)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	summary := m.userSummaryLocked(record)
	return &summary, nil
}

func (m *Manager) ListGroups() []Group {
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	groups := make([]Group, 0, len(m.data.Groups))
	for _, group := range m.data.Groups {
		groups = append(groups, m.groupSummaryLocked(group))
	}
	slices.SortFunc(groups, func(a, b Group) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return groups
}

func (m *Manager) CreateGroup(name string) (*Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("group name is required")
	}

	now := time.Now()
	record := &groupRecord{
		ID:        randomToken(14),
		Name:      name,
		CreatedAt: now.Unix(),
		UpdatedAt: now.Unix(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if m.groupNameExistsLocked(name, "") {
		return nil, fmt.Errorf("a group with this name already exists")
	}
	m.data.Groups[record.ID] = record
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	summary := m.groupSummaryLocked(record)
	return &summary, nil
}

func (m *Manager) DeleteGroup(groupID string) error {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	if _, ok := m.data.Groups[groupID]; !ok {
		return fmt.Errorf("group not found")
	}
	delete(m.data.Groups, groupID)
	for _, user := range m.data.Users {
		user.GroupIDs = removeString(user.GroupIDs, groupID)
		user.UpdatedAt = now.Unix()
	}
	return m.saveAndNotifyLocked()
}

func (m *Manager) SetUserGroups(userID string, groupIDs []string) error {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	user, ok := m.data.Users[userID]
	if !ok {
		return fmt.Errorf("user not found")
	}
	user.GroupIDs = filterExistingGroupIDs(groupIDs, m.data.Groups)
	user.UpdatedAt = now.Unix()
	return m.saveAndNotifyLocked()
}

// SetUserPassword is the admin reset. It signs the user out everywhere and
// ends the OAuth logins; with revokePersonalTokens the personal tokens too.
func (m *Manager) SetUserPassword(userID, password string, revokePersonalTokens bool) error {
	if len(password) < 10 {
		return fmt.Errorf("password must be at least 10 characters long")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	user, ok := m.data.Users[userID]
	if !ok {
		return fmt.Errorf("user not found")
	}

	user.PasswordHash = string(hash)
	user.UpdatedAt = now.Unix()
	// An admin reset usually means the old password leaked or was lost:
	// sign the user out of every browser session.
	m.deleteUserSessionsLocked(userID, "")
	m.revokeUserCredentialsLocked(userID, revokePersonalTokens)
	return m.saveAndNotifyLocked()
}

func (m *Manager) SetUserAdmin(userID string, isAdmin bool) error {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	user, ok := m.data.Users[userID]
	if !ok {
		return fmt.Errorf("user not found")
	}
	if user.IsAdmin && !isAdmin && m.adminCountLocked() <= 1 {
		return fmt.Errorf("at least one admin user must remain")
	}

	user.IsAdmin = isAdmin
	user.UpdatedAt = now.Unix()
	return m.saveAndNotifyLocked()
}

func (m *Manager) DeleteUser(userID string) error {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	user, ok := m.data.Users[userID]
	if !ok {
		return fmt.Errorf("user not found")
	}
	if user.IsAdmin && m.adminCountLocked() <= 1 {
		return fmt.Errorf("at least one admin user must remain")
	}

	delete(m.data.Users, userID)
	delete(m.data.EmailIndex, user.Email)
	for token, session := range m.data.Sessions {
		if session.UserID == userID {
			delete(m.data.Sessions, token)
		}
	}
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
	for tokenID, record := range m.data.PersonalTokens {
		if record.UserID == userID {
			delete(m.data.PersonalTokens, tokenID)
		}
	}
	for routeID, record := range m.data.RouteSecrets {
		delete(record.UserUpstreamBearers, userID)
		delete(record.UserUpstreamOAuth, userID)
		m.deleteEmptyRouteSecretLocked(routeID)
	}
	return m.saveAndNotifyLocked()
}

func (m *Manager) ListUserDevices(userID string) []UserDevice {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	return m.userDevicesLocked(userID)
}

func (m *Manager) RevokeUserDevice(userID, deviceID string) error {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return fmt.Errorf("device_id is required")
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	if _, ok := m.data.Users[userID]; !ok {
		return fmt.Errorf("user not found")
	}

	removed := false
	for token, record := range m.data.RefreshTokens {
		if record.UserID == userID && grantDeviceID(record.UserID, record.ClientID, record.Resource) == deviceID {
			delete(m.data.RefreshTokens, token)
			removed = true
		}
	}
	for token, record := range m.data.AccessTokens {
		if record.UserID == userID && grantDeviceID(record.UserID, record.ClientID, record.Resource) == deviceID {
			delete(m.data.AccessTokens, token)
			removed = true
		}
	}
	for code, record := range m.data.AuthCodes {
		if record.UserID == userID && grantDeviceID(record.UserID, record.ClientID, record.Resource) == deviceID {
			delete(m.data.AuthCodes, code)
			removed = true
		}
	}
	if !removed {
		return fmt.Errorf("device not found")
	}
	return m.saveAndNotifyLocked()
}

// CreatePersonalAccessToken creates a personal token for the given MCP
// servers. The account page always passes at least one. Without any the
// token is a gateway-wide one as before route-bound personal tokens; it is
// refused once RequireBoundPersonalTokens is on.
func (m *Manager) CreatePersonalAccessToken(userID, name string, ttl time.Duration, resources ...string) (string, PersonalAccessToken, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "OpenAPI Bearer Token"
	}
	if ttl < 0 {
		return "", PersonalAccessToken{}, fmt.Errorf("ttl must not be negative")
	}

	now := time.Now()
	rawToken := "mgw_" + randomToken(32)
	record := &personalTokenRecord{
		ID:        randomToken(16),
		Name:      name,
		TokenHash: hashPersonalAccessToken(rawToken),
		UserID:    userID,
		Scope:     "mcp",
		Resources: slices.Clone(resources),
		CreatedAt: now.Unix(),
	}
	if ttl > 0 {
		record.ExpiresAt = now.Add(ttl).Unix()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if _, ok := m.data.Users[userID]; !ok {
		return "", PersonalAccessToken{}, fmt.Errorf("user not found")
	}
	m.data.PersonalTokens[record.ID] = record
	if err := m.saveLocked(); err != nil {
		return "", PersonalAccessToken{}, err
	}
	return rawToken, personalTokenSummary(record), nil
}

func (m *Manager) ListUserPersonalAccessTokens(userID string) []PersonalAccessToken {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	tokens := make([]PersonalAccessToken, 0)
	for _, record := range m.data.PersonalTokens {
		if record.UserID == userID {
			tokens = append(tokens, personalTokenSummary(record))
		}
	}
	slices.SortFunc(tokens, func(a, b PersonalAccessToken) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return tokens
}

func (m *Manager) RevokeUserPersonalAccessToken(userID, tokenID string) error {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return fmt.Errorf("token_id is required")
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	record, ok := m.data.PersonalTokens[tokenID]
	if !ok || record.UserID != userID {
		return fmt.Errorf("token not found")
	}
	delete(m.data.PersonalTokens, tokenID)
	return m.saveAndNotifyLocked()
}

func (m *Manager) createUser(email, password string, isAdmin bool, enforceAllowlist bool) (*userRecord, error) {
	email = normalizeEmail(email)
	if !stringsContainsAt(email) {
		return nil, fmt.Errorf("please provide a valid email address")
	}
	if len(password) < 10 {
		return nil, fmt.Errorf("password must be at least 10 characters long")
	}
	if enforceAllowlist && !m.emailAllowed(email) {
		return nil, fmt.Errorf("this email address is not allowed to register on this gateway")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	user := &userRecord{
		ID:           randomToken(18),
		Email:        email,
		PasswordHash: string(hash),
		IsAdmin:      isAdmin,
		CreatedAt:    now.Unix(),
		UpdatedAt:    now.Unix(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if _, exists := m.data.EmailIndex[email]; exists {
		return nil, fmt.Errorf("a user with this email already exists")
	}
	m.data.Users[user.ID] = user
	m.data.EmailIndex[email] = user.ID
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return user, nil
}

func (m *Manager) adminCountLocked() int {
	count := 0
	for _, user := range m.data.Users {
		if user.IsAdmin {
			count++
		}
	}
	return count
}

func (m *Manager) userSummaryLocked(user *userRecord) User {
	groupIDs := filterExistingGroupIDs(user.GroupIDs, m.data.Groups)
	return User{
		ID:         user.ID,
		Email:      user.Email,
		IsAdmin:    user.IsAdmin,
		GroupIDs:   groupIDs,
		GroupNames: m.groupNamesLocked(groupIDs),
		CreatedAt:  time.Unix(user.CreatedAt, 0),
		UpdatedAt:  time.Unix(user.UpdatedAt, 0),

		SecondFactorEnabled:  user.hasSecondFactor(),
		SecondFactorRequired: m.secondFactorRequiredLocked(user),
	}
}

func (m *Manager) groupSummaryLocked(group *groupRecord) Group {
	count := 0
	for _, user := range m.data.Users {
		if slices.Contains(user.GroupIDs, group.ID) {
			count++
		}
	}
	return Group{
		ID:          group.ID,
		Name:        group.Name,
		MemberCount: count,
		CreatedAt:   time.Unix(group.CreatedAt, 0),
		UpdatedAt:   time.Unix(group.UpdatedAt, 0),
	}
}

func personalTokenSummary(record *personalTokenRecord) PersonalAccessToken {
	token := PersonalAccessToken{
		ID:        record.ID,
		Name:      record.Name,
		Scope:     record.Scope,
		Resource:  record.Resource,
		Resources: slices.Clone(record.Resources),
		CreatedAt: time.Unix(record.CreatedAt, 0),
	}
	if record.ExpiresAt > 0 {
		token.ExpiresAt = time.Unix(record.ExpiresAt, 0)
	}
	if record.LastUsedAt > 0 {
		token.LastUsedAt = time.Unix(record.LastUsedAt, 0)
	}
	return token
}

func (m *Manager) userDevicesLocked(userID string) []UserDevice {
	type accumulator struct {
		device UserDevice
	}

	devicesByID := map[string]*accumulator{}
	for _, record := range m.data.RefreshTokens {
		if record.UserID != userID || record.RotatedAt > 0 {
			continue
		}
		deviceID := grantDeviceID(record.UserID, record.ClientID, record.Resource)
		acc := devicesByID[deviceID]
		if acc == nil {
			client := m.data.Clients[record.ClientID]
			device := UserDevice{
				ID:               deviceID,
				ClientID:         record.ClientID,
				ClientName:       record.ClientID,
				Resource:         record.Resource,
				Scope:            record.Scope,
				TokenCount:       0,
				CreatedAt:        time.Unix(record.IssuedAt, 0),
				LastUsedAt:       time.Unix(record.IssuedAt, 0),
				RefreshExpiresAt: time.Unix(record.ExpiresAt, 0),
			}
			if client != nil {
				device.ClientName = client.Name
				device.RedirectURIs = append([]string(nil), client.RedirectURIs...)
			}
			acc = &accumulator{device: device}
			devicesByID[deviceID] = acc
		}
		issuedAt := time.Unix(record.IssuedAt, 0)
		expiresAt := time.Unix(record.ExpiresAt, 0)
		if issuedAt.Before(acc.device.CreatedAt) {
			acc.device.CreatedAt = issuedAt
		}
		if issuedAt.After(acc.device.LastUsedAt) {
			acc.device.LastUsedAt = issuedAt
		}
		if expiresAt.After(acc.device.RefreshExpiresAt) {
			acc.device.RefreshExpiresAt = expiresAt
		}
		acc.device.TokenCount++
	}

	devices := make([]UserDevice, 0, len(devicesByID))
	for _, acc := range devicesByID {
		devices = append(devices, acc.device)
	}
	slices.SortFunc(devices, func(a, b UserDevice) int {
		return b.LastUsedAt.Compare(a.LastUsedAt)
	})
	return devices
}

func grantDeviceID(userID, clientID, resource string) string {
	sum := sha256.Sum256([]byte(userID + "\x00" + clientID + "\x00" + resource))
	return base64.RawURLEncoding.EncodeToString(sum[:18])
}

func (m *Manager) groupNamesLocked(groupIDs []string) []string {
	names := make([]string, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		if group, ok := m.data.Groups[groupID]; ok {
			names = append(names, group.Name)
		}
	}
	slices.Sort(names)
	return names
}

func (m *Manager) groupNameExistsLocked(name, exceptID string) bool {
	needle := strings.ToLower(strings.TrimSpace(name))
	for id, group := range m.data.Groups {
		if id == exceptID {
			continue
		}
		if strings.ToLower(strings.TrimSpace(group.Name)) == needle {
			return true
		}
	}
	return false
}

func filterExistingGroupIDs(groupIDs []string, groups map[string]*groupRecord) []string {
	if len(groupIDs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(groupIDs))
	out := make([]string, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		groupID = strings.TrimSpace(groupID)
		if groupID == "" {
			continue
		}
		if _, exists := groups[groupID]; !exists {
			continue
		}
		if _, exists := seen[groupID]; exists {
			continue
		}
		seen[groupID] = struct{}{}
		out = append(out, groupID)
	}
	return out
}

func removeString(values []string, target string) []string {
	out := values[:0]
	for _, value := range values {
		if value != target {
			out = append(out, value)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stringsContainsAt(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == '@' {
			return true
		}
	}
	return false
}

// OAuthClient is what the admin area shows about a registered OAuth client.
type OAuthClient struct {
	ID           string
	Name         string
	RedirectURIs []string
	CreatedAt    time.Time
	// UserCount and TokenCount cover the logins that are still alive:
	// unexpired access tokens and refresh tokens that were not exchanged yet.
	UserCount  int
	TokenCount int
	// RedirectAllowed is false when a redirect URI no longer meets the
	// redirect rules; such a client is refused at /authorize and /token.
	RedirectAllowed bool
}

// ListOAuthClients returns the registered OAuth clients, the refused ones
// first, then the newest first.
func (m *Manager) ListOAuthClients() []OAuthClient {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	tokens := make(map[string]int, len(m.data.Clients))
	users := make(map[string]map[string]struct{}, len(m.data.Clients))
	count := func(clientID, userID string) {
		tokens[clientID]++
		if users[clientID] == nil {
			users[clientID] = make(map[string]struct{})
		}
		users[clientID][userID] = struct{}{}
	}
	// Expired tokens and refresh tokens that were already exchanged are kept
	// for a while (reuse detection) but are no live login.
	nowUnix := now.Unix()
	for _, record := range m.data.AccessTokens {
		if record.ExpiresAt > nowUnix {
			count(record.ClientID, record.UserID)
		}
	}
	for _, record := range m.data.RefreshTokens {
		if record.RotatedAt == 0 && record.ExpiresAt > nowUnix {
			count(record.ClientID, record.UserID)
		}
	}

	clients := make([]OAuthClient, 0, len(m.data.Clients))
	for _, client := range m.data.Clients {
		clients = append(clients, OAuthClient{
			ID:              client.ID,
			Name:            client.Name,
			RedirectURIs:    slices.Clone(client.RedirectURIs),
			CreatedAt:       time.Unix(client.CreatedAt, 0),
			UserCount:       len(users[client.ID]),
			TokenCount:      tokens[client.ID],
			RedirectAllowed: m.clientRedirectURIsAllowed(client),
		})
	}
	slices.SortFunc(clients, func(a, b OAuthClient) int {
		if a.RedirectAllowed != b.RedirectAllowed {
			if a.RedirectAllowed {
				return 1
			}
			return -1
		}
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return clients
}

// DeleteOAuthClient removes a registered client and ends every login made
// through it. The client has to register again before it can be used.
func (m *Manager) DeleteOAuthClient(clientID string) error {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return fmt.Errorf("client_id is required")
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)

	if _, ok := m.data.Clients[clientID]; !ok {
		return fmt.Errorf("client not found")
	}
	m.deleteClientLocked(clientID)
	log.Printf("oauth client deleted by admin client_id=%s", clientID)
	return m.saveAndNotifyLocked()
}
