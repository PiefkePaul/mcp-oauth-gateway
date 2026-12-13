package auth

import (
	"errors"
	"testing"
)

// A client that changes its redirect URIs or its name through RFC 7592 must
// not keep the tokens it got under the old values: routes can choose the
// upstream identity by redirect host (client_upstream_bearer_keys).
func TestClientUpdateOfRedirectURIsRevokesItsGrants(t *testing.T) {
	login := newCredentialTestLogin(t)
	tokens := login.login(t)
	regToken := login.client.RegistrationAccessToken
	if regToken == "" {
		t.Fatal("test client has no registration access token")
	}

	update := func(name string, redirectURIs []string) {
		t.Helper()
		_, err := login.manager.updateClientRegistration(login.client.ID, "Bearer "+regToken, clientMetadataRequest{
			ClientID:                login.client.ID,
			ClientName:              name,
			RedirectURIs:            redirectURIs,
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			TokenEndpointAuthMethod: "none",
		})
		if err != nil {
			t.Fatalf("update: %v", err)
		}
	}

	// Unchanged name and redirect URIs: the login stays.
	update("Claude Code", []string{"http://localhost:33418/callback"})
	if _, err := login.manager.ValidateAccessToken(tokens.AccessToken, credentialTestResource); err != nil {
		t.Fatalf("an update without identity change must keep the token: %v", err)
	}

	// The attack from the review: switch the redirect URI to claude.ai.
	update("Claude Code", []string{"https://claude.ai/api/mcp/auth_callback"})
	if _, err := login.manager.ValidateAccessToken(tokens.AccessToken, credentialTestResource); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("access token must be revoked after a redirect change, got %v", err)
	}
	if _, err := login.refresh(tokens.RefreshToken); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("refresh token must be revoked after a redirect change, got %v", err)
	}
	info, ok := login.manager.OAuthClientInfo(login.client.ID)
	if !ok || len(info.RedirectURIs) != 1 || info.RedirectURIs[0] != "https://claude.ai/api/mcp/auth_callback" {
		t.Fatalf("client info: %+v %v", info, ok)
	}
}

func TestClientUpdateOfNameRevokesItsGrants(t *testing.T) {
	login := newCredentialTestLogin(t)
	tokens := login.login(t)
	_, err := login.manager.updateClientRegistration(login.client.ID, "Bearer "+login.client.RegistrationAccessToken, clientMetadataRequest{
		ClientID:                login.client.ID,
		ClientName:              "Something else",
		RedirectURIs:            []string{"http://localhost:33418/callback"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := login.manager.ValidateAccessToken(tokens.AccessToken, credentialTestResource); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("access token must be revoked after a name change, got %v", err)
	}
}
