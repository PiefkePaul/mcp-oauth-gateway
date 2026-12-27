package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// decryptedStore returns the store file as the JSON the gateway encrypts.
func decryptedStore(t *testing.T, manager *Manager) []byte {
	t.Helper()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if err := manager.saveLocked(); err != nil {
		t.Fatalf("save: %v", err)
	}
	plain, err := json.Marshal(manager.data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return plain
}

// A session token, an authorization code, an access token and a refresh
// token are usable, and none of them stands in the store.
func TestStoreHoldsNoUsableTokens(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sessionCookieFor(t, manager, sfEmail)
	userID := sfUser(t, manager, sfEmail).ID
	client, err := manager.registerClientFromMetadata(clientMetadataRequest{
		ClientName:              "Test",
		RedirectURIs:            []string{"https://chat.example.com/cb"},
		TokenEndpointAuthMethod: "none",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	const resource = "https://mcp.example.com/camoufox/mcp"
	code, err := manager.createAuthorizationCode(userID, &authorizeParams{ClientID: client.ID, RedirectURI: "https://chat.example.com/cb", Scope: "mcp", Resource: resource})
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	manager.mu.Lock()
	tokens := manager.issueTokenSetLocked(time.Now(), userID, client.ID, "grant", "mcp", resource)
	manager.mu.Unlock()

	if !sfSessionWorks(manager, session) {
		t.Fatalf("the session must work")
	}
	if _, err := manager.ValidateAccessToken(tokens.AccessToken, resource); err != nil {
		t.Fatalf("the access token must work: %v", err)
	}

	plain := decryptedStore(t, manager)
	for name, secret := range map[string]string{"session token": session.Value, "authorization code": code, "access token": tokens.AccessToken, "refresh token": tokens.RefreshToken} {
		if secret == "" {
			t.Fatalf("no %s issued", name)
		}
		if bytes.Contains(plain, []byte(secret)) {
			t.Fatalf("the %s stands in the store", name)
		}
	}
	for _, records := range []int{len(manager.data.Sessions), len(manager.data.AuthCodes), len(manager.data.AccessTokens), len(manager.data.RefreshTokens)} {
		if records != 1 {
			t.Fatalf("expected one record per kind, got %d", records)
		}
	}
}

// A store from before the hashes is moved over at the start, and what was
// valid before stays valid.
func TestOldStoreIsMovedToHashesWithoutSigningAnyoneOut(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	userID := sfUser(t, manager, sfEmail).ID
	later := time.Now().Add(time.Hour).Unix()
	manager.mu.Lock()
	manager.data.Sessions["old-session"] = &sessionRecord{Token: "old-session", UserID: userID, ExpiresAt: later}
	manager.data.AuthCodes["old-code"] = &authCodeRecord{Code: "old-code", UserID: userID, ClientID: "c", ExpiresAt: later}
	manager.data.AccessTokens["old-access"] = &accessTokenRecord{Token: "old-access", UserID: userID, ClientID: "c", Resource: "https://mcp.example.com/camoufox/mcp", ExpiresAt: later}
	manager.data.RefreshTokens["old-refresh"] = &refreshTokenRecord{Token: "old-refresh", UserID: userID, ClientID: "c", ExpiresAt: later}
	if err := manager.saveLocked(); err != nil {
		t.Fatalf("save: %v", err)
	}
	cfg := manager.cfg
	manager.mu.Unlock()
	before, err := os.ReadFile(cfg.StorePath)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}

	cfg.BootstrapEmail, cfg.BootstrapPassword = "", ""
	reloaded, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	after, err := os.ReadFile(cfg.StorePath)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if bytes.Equal(before, after) {
		t.Fatalf("the moved store must be written back at the start")
	}
	if !sfSessionWorks(reloaded, &http.Cookie{Name: testSessionCookie, Value: "old-session"}) {
		t.Fatalf("the old session must still work")
	}
	if _, err := reloaded.ValidateAccessToken("old-access", "https://mcp.example.com/camoufox/mcp"); err != nil {
		t.Fatalf("the old access token must still work: %v", err)
	}
	plain := string(decryptedStore(t, reloaded))
	for _, secret := range []string{"old-session", "old-code", "old-access", "old-refresh"} {
		if strings.Contains(plain, secret) {
			t.Fatalf("%s is still in the store", secret)
		}
	}
	reloaded.mu.Lock()
	defer reloaded.mu.Unlock()
	for name, ok := range map[string]bool{
		"session": reloaded.data.Sessions[tokenKey("old-session")] != nil,
		"code":    reloaded.data.AuthCodes[tokenKey("old-code")] != nil,
		"access":  reloaded.data.AccessTokens[tokenKey("old-access")] != nil,
		"refresh": reloaded.data.RefreshTokens[tokenKey("old-refresh")] != nil,
	} {
		if !ok {
			t.Fatalf("the %s record is not under its hash", name)
		}
	}
	if len(reloaded.data.Sessions) != 1 || len(reloaded.data.AuthCodes) != 1 || len(reloaded.data.AccessTokens) != 1 || len(reloaded.data.RefreshTokens) != 1 {
		t.Fatalf("no record may be doubled or lost")
	}
}

// A hash from the store is not a token: presenting it gets nothing.
func TestStoredHashIsNotAToken(t *testing.T) {
	manager := newTestManager(t, sfEmail, sfPassword)
	session := sessionCookieFor(t, manager, sfEmail)
	if sfSessionWorks(manager, &http.Cookie{Name: testSessionCookie, Value: tokenKey(session.Value)}) {
		t.Fatalf("the stored hash must not sign in")
	}
	if sfSessionWorks(manager, &http.Cookie{Name: testSessionCookie, Value: strings.TrimPrefix(tokenKey(session.Value), tokenKeyPrefix)}) {
		t.Fatalf("the bare hash must not sign in")
	}
	// Loading again must not hash the hashes a second time.
	manager.mu.Lock()
	changed := hashStoredTokens(manager.data)
	manager.mu.Unlock()
	if changed || !sfSessionWorks(manager, session) {
		t.Fatalf("a store that is already hashed must stay as it is")
	}
}
