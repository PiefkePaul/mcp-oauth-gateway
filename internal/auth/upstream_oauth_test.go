package auth

import (
	"path/filepath"
	"testing"
	"time"
)

func newUpstreamOAuthTestManager(t *testing.T, storePath string) *Manager {
	t.Helper()
	manager, err := NewManager(Config{
		StorePath:            storePath,
		MasterKey:            []byte("0123456789abcdef0123456789abcdef"),
		AccessTokenTTL:       time.Hour,
		RefreshTokenTTL:      24 * time.Hour,
		AuthorizationCodeTTL: 10 * time.Minute,
		SessionTTL:           24 * time.Hour,
		PublicBaseURL:        "https://mcp.example.com",
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	return manager
}

func TestUpstreamOAuthStore(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "auth-store.enc")
	manager := newUpstreamOAuthTestManager(t, storePath)
	alice, err := manager.CreateUser("alice@example.com", "super-secret-password", false)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	bob, err := manager.CreateUser("bob@example.com", "super-secret-password", false)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	client := UpstreamOAuthClient{Issuer: "https://mcp.notion.com", ClientID: "client-1", RedirectURI: "https://mcp.example.com/account/connections/callback"}
	if err := manager.SetRouteUpstreamOAuthClient("notion", client); err != nil {
		t.Fatalf("store client: %v", err)
	}
	for _, user := range []*User{alice, bob} {
		token := UpstreamOAuthToken{AccessToken: "at-" + user.ID, RefreshToken: "rt-" + user.ID, Issuer: client.Issuer, ClientID: client.ClientID, ConnectedAt: time.Now().Unix()}
		if err := manager.SetRouteUserUpstreamOAuth("notion", user.ID, token); err != nil {
			t.Fatalf("store token: %v", err)
		}
	}
	if err := manager.SetRouteUserUpstreamOAuth("notion", "nobody", UpstreamOAuthToken{AccessToken: "x"}); err == nil {
		t.Fatalf("stored a token for an unknown user")
	}

	// Survives a restart, encrypted on disk.
	reloaded := newUpstreamOAuthTestManager(t, storePath)
	if token, ok := reloaded.RouteUserUpstreamOAuth("notion", alice.ID); !ok || token.RefreshToken != "rt-"+alice.ID {
		t.Fatalf("token not reloaded: %+v %v", token, ok)
	}
	if stored, ok := reloaded.RouteUpstreamOAuthClient("notion"); !ok || stored.ClientID != "client-1" {
		t.Fatalf("client not reloaded: %+v %v", stored, ok)
	}

	// Renaming the route keeps everything, deleting a user removes theirs.
	if err := reloaded.RenameRouteSecrets("notion", "notion-hosted"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if reloaded.RouteUpstreamOAuthUserCount("notion-hosted") != 2 || reloaded.RouteUpstreamOAuthUserCount("notion") != 0 {
		t.Fatalf("rename did not move the connections")
	}
	if err := reloaded.DeleteUser(bob.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if _, ok := reloaded.RouteUserUpstreamOAuth("notion-hosted", bob.ID); ok {
		t.Fatalf("deleted user's upstream tokens are still stored")
	}

	// A new registration orphans the tokens of the old one.
	client.ClientID = "client-2"
	if err := reloaded.SetRouteUpstreamOAuthClient("notion-hosted", client); err != nil {
		t.Fatalf("store client: %v", err)
	}
	if _, ok := reloaded.RouteUserUpstreamOAuth("notion-hosted", alice.ID); ok {
		t.Fatalf("tokens of the replaced registration are still stored")
	}

	if err := reloaded.ClearRouteUpstreamOAuth("notion-hosted"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, ok := reloaded.RouteUpstreamOAuthClient("notion-hosted"); ok {
		t.Fatalf("client registration survived clearing")
	}
}
