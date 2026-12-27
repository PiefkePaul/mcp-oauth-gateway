package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
	"time"
)

// A client that registered a plain-HTTP redirect URI while its origin was
// listed in MCP_GATEWAY_ALLOWED_REDIRECT_ORIGINS must stop working as soon as
// the operator removes that origin: no new login, no code exchange and no
// refresh. Without this the stored registration would outlive the setting.

const httpRedirectForPolicyTest = "http://openwebui.internal:8080/oauth/clients/mcp:camoufox/callback"

func registerHTTPRedirectClient(t *testing.T, manager *Manager) *clientRecord {
	t.Helper()
	manager.cfg.AllowedRedirectOrigins = []string{"http://openwebui.internal:8080"}
	client, err := manager.registerClient("Open WebUI", []string{httpRedirectForPolicyTest}, nil, nil, "client_secret_post")
	if err != nil {
		t.Fatalf("register client: %v", err)
	}
	return client
}

func policyTestAuthorizeValues(clientID, redirectURI, challenge string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"mcp"},
		"resource":              {"https://mcp.example.com/camoufox/mcp"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"state-1"},
	}
}

func TestStoredClientIsRefusedOnceItsRedirectOriginIsNoLongerAllowed(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	client := registerHTTPRedirectClient(t, manager)
	userID := manager.ListUsers()[0].ID

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	values := policyTestAuthorizeValues(client.ID, httpRedirectForPolicyTest, challenge)

	// While the origin is listed, everything works.
	params, _, err := manager.parseAuthorizeRequest(false, false, values)
	if err != nil {
		t.Fatalf("authorize while the origin is allowed: %v", err)
	}
	code, err := manager.createAuthorizationCode(userID, params)
	if err != nil {
		t.Fatalf("create code: %v", err)
	}
	tokens, err := manager.exchangeAuthorizationCode(client.ID, client.Secret, "client_secret_post", code, params.RedirectURI, verifier, params.Resource)
	if err != nil {
		t.Fatalf("exchange while the origin is allowed: %v", err)
	}
	identity, err := manager.ValidateAccessToken(tokens.AccessToken, params.Resource)
	if err != nil {
		t.Fatalf("access token while the origin is allowed: %v", err)
	}
	if _, ok := manager.RevalidateIdentity(identity); !ok {
		t.Fatalf("revalidate while the origin is allowed")
	}
	pendingCode, err := manager.createAuthorizationCode(userID, params)
	if err != nil {
		t.Fatalf("create second code: %v", err)
	}

	// The operator removes the origin.
	manager.cfg.AllowedRedirectOrigins = nil

	if _, _, err := manager.parseAuthorizeRequest(false, false, values); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("authorize after removal: want ErrInvalidClient, got %v", err)
	}
	if _, err := manager.exchangeAuthorizationCode(client.ID, client.Secret, "client_secret_post", pendingCode, params.RedirectURI, verifier, params.Resource); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("code exchange after removal: want ErrInvalidClient, got %v", err)
	}
	if _, err := manager.refreshToken(client.ID, client.Secret, "client_secret_post", tokens.RefreshToken, params.Resource); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("refresh after removal: want ErrInvalidClient, got %v", err)
	}
	// Tokens issued before the removal stop working at once.
	if _, err := manager.ValidateAccessToken(tokens.AccessToken, params.Resource); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("access token after removal: want ErrInvalidToken, got %v", err)
	}
	if identity == nil {
		t.Fatalf("no identity before the removal")
	}
	if _, ok := manager.RevalidateIdentity(identity); ok {
		t.Fatalf("a running connection of a refused client must not be revalidated")
	}
}

func TestStoredHTTPSAndLoopbackClientsKeepWorkingWithoutAllowedOrigins(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	manager.cfg.AllowedRedirectOrigins = nil

	for _, redirectURI := range []string{
		"https://chat.example.org/oauth/clients/mcp:camoufox/callback",
		"http://127.0.0.1:33418/callback",
		"http://localhost:8976/oauth/callback",
	} {
		client, err := manager.registerClient("Client", []string{redirectURI}, nil, nil, "none")
		if err != nil {
			t.Fatalf("register %s: %v", redirectURI, err)
		}
		if _, _, err := manager.parseAuthorizeRequest(false, false, policyTestAuthorizeValues(client.ID, redirectURI, "challenge-value-with-enough-length-0123456789abc")); err != nil {
			t.Fatalf("authorize with %s: %v", redirectURI, err)
		}
	}
}

func TestListOAuthClientsMarksRefusedClientsAndCountsLogins(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	refused := registerHTTPRedirectClient(t, manager)
	manager.cfg.AllowedRedirectOrigins = nil
	allowed, err := manager.registerClient("Claude", []string{"https://claude.ai/api/mcp/auth_callback"}, nil, nil, "none")
	if err != nil {
		t.Fatalf("register client: %v", err)
	}
	userID := manager.ListUsers()[0].ID
	// A refresh leaves the exchanged refresh token in the store for reuse
	// detection. It must not be counted as a login.
	manager.mu.Lock()
	first := manager.issueTokenSetLocked(time.Now(), userID, allowed.ID, "", "mcp", "https://mcp.example.com/camoufox/mcp")
	manager.mu.Unlock()
	if _, err := manager.refreshToken(allowed.ID, "", "none", first.RefreshToken, "https://mcp.example.com/camoufox/mcp"); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	manager.mu.Lock()
	for token, record := range manager.data.AccessTokens {
		if token == tokenKey(first.AccessToken) {
			record.ExpiresAt = time.Now().Add(-time.Minute).Unix()
		}
	}
	rotated := 0
	for _, record := range manager.data.RefreshTokens {
		if record.RotatedAt > 0 {
			rotated++
		}
	}
	manager.mu.Unlock()
	if rotated != 1 {
		t.Fatalf("want 1 exchanged refresh token in the store, got %d", rotated)
	}

	clients := manager.ListOAuthClients()
	if len(clients) != 2 {
		t.Fatalf("want 2 clients, got %d", len(clients))
	}
	if clients[0].ID != refused.ID || clients[0].RedirectAllowed {
		t.Fatalf("the refused client must come first and be marked: %+v", clients[0])
	}
	if clients[1].ID != allowed.ID || !clients[1].RedirectAllowed {
		t.Fatalf("the allowed client must be marked as allowed: %+v", clients[1])
	}
	if clients[1].UserCount != 1 || clients[1].TokenCount != 2 {
		t.Fatalf("want 1 user and 2 tokens (access and refresh), got %d and %d", clients[1].UserCount, clients[1].TokenCount)
	}
	if clients[0].UserCount != 0 || clients[0].TokenCount != 0 {
		t.Fatalf("the unused client must show no logins: %+v", clients[0])
	}
}

func TestDeleteOAuthClientEndsItsLogins(t *testing.T) {
	manager := newTestManager(t, "admin@example.com", "super-secret-password")
	client, err := manager.registerClient("Claude", []string{"https://claude.ai/api/mcp/auth_callback"}, nil, nil, "none")
	if err != nil {
		t.Fatalf("register client: %v", err)
	}
	other, err := manager.registerClient("Other", []string{"https://other.example.org/callback"}, nil, nil, "none")
	if err != nil {
		t.Fatalf("register other client: %v", err)
	}
	userID := manager.ListUsers()[0].ID
	resource := "https://mcp.example.com/camoufox/mcp"
	manager.mu.Lock()
	tokens := manager.issueTokenSetLocked(time.Now(), userID, client.ID, "", "mcp", resource)
	otherTokens := manager.issueTokenSetLocked(time.Now(), userID, other.ID, "", "mcp", resource)
	manager.mu.Unlock()

	if _, err := manager.ValidateAccessToken(tokens.AccessToken, resource); err != nil {
		t.Fatalf("the token must be valid before the client is deleted")
	}
	if err := manager.DeleteOAuthClient(client.ID); err != nil {
		t.Fatalf("delete client: %v", err)
	}
	if _, err := manager.ValidateAccessToken(tokens.AccessToken, resource); err == nil {
		t.Fatalf("the access token must end with its client")
	}
	if _, err := manager.refreshToken(client.ID, "", "none", tokens.RefreshToken, resource); err == nil {
		t.Fatalf("the refresh token must end with its client")
	}
	if _, err := manager.ValidateAccessToken(otherTokens.AccessToken, resource); err != nil {
		t.Fatalf("another client's token must stay valid")
	}
	if clients := manager.ListOAuthClients(); len(clients) != 1 || clients[0].ID != other.ID {
		t.Fatalf("only the other client must remain: %+v", clients)
	}
	if err := manager.DeleteOAuthClient(client.ID); err == nil {
		t.Fatalf("deleting an unknown client must fail")
	}
	if err := manager.DeleteOAuthClient("  "); err == nil {
		t.Fatalf("an empty client id must fail")
	}
}
