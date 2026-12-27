package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func openIDRequest(server *Server, path, agent string) int {
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com"+path, nil)
	req.Header.Set("User-Agent", agent)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec.Code
}

// A client that asks for the OpenID document shows up in the log once, on
// both forms of the path, and the answer stays as it was.
func TestOpenIDConfigurationRequestsAreLoggedOncePerClient(t *testing.T) {
	server := newTestServer(t)
	buf := captureLog(t)

	for i := 0; i < 3; i++ {
		if code := openIDRequest(server, "/.well-known/openid-configuration", "client-a/1.0"); code != http.StatusOK {
			t.Fatalf("the document must still be served: %d", code)
		}
	}
	openIDRequest(server, "/.well-known/openid-configuration/demo", "client-b/2.0")
	openIDRequest(server, "/.well-known/oauth-authorization-server", "client-c/3.0")

	out := buf.String()
	if got := strings.Count(out, `user_agent="client-a/1.0"`); got != 1 {
		t.Fatalf("client-a must be logged once, got %d:\n%s", got, out)
	}
	if !strings.Contains(out, `path="/.well-known/openid-configuration/demo" user_agent="client-b/2.0"`) {
		t.Fatalf("the path form with a suffix must be logged:\n%s", out)
	}
	if strings.Contains(out, "client-c") {
		t.Fatalf("the OAuth metadata path must not be logged:\n%s", out)
	}
}

// What a request sends cannot break the log: no line breaks, no long text,
// no endless list of names.
func TestOpenIDConfigurationLogIsBounded(t *testing.T) {
	server := newTestServer(t)
	buf := captureLog(t)

	openIDRequest(server, "/.well-known/openid-configuration", "evil\tname\x7f"+strings.Repeat("x", 500))
	line := buf.String()
	if strings.Count(line, "\n") != 1 || !strings.Contains(line, `user_agent="evilnamexxx`) || len(line) > 400 {
		t.Fatalf("unexpected log line (%d bytes): %q", len(line), line)
	}
	openIDRequest(server, "/.well-known/openid-configuration", "")
	if !strings.Contains(buf.String(), `user_agent="(none)"`) {
		t.Fatalf("a request without a client name must be logged as such:\n%s", buf.String())
	}

	for i := 0; i < 3*maxLoggedOpenIDClients; i++ {
		openIDRequest(server, "/.well-known/openid-configuration", fmt.Sprintf("flood-%d", i))
	}
	if got := strings.Count(buf.String(), "openid-configuration requested"); got != maxLoggedOpenIDClients {
		t.Fatalf("expected %d log lines, got %d", maxLoggedOpenIDClients, got)
	}
	// Once the list is full the log says so, once: after that a missing line
	// proves nothing.
	if got := strings.Count(buf.String(), "further ones are not logged"); got != 1 {
		t.Fatalf("the full list must be announced exactly once, got %d", got)
	}
}

// The path comes from the request too. It cannot start a forged log line,
// carry control characters or blow up the line.
func TestOpenIDConfigurationLogCleansThePath(t *testing.T) {
	server := newTestServer(t)
	buf := captureLog(t)

	openIDRequest(server, "/.well-known/openid-configuration/x%0a2026/12/27%2020:00:00%20login%20succeeded%20admin=true", "forger/1.0")
	openIDRequest(server, "/.well-known/openid-configuration/%1b[31m"+strings.Repeat("y", 60000), "flooder/1.0")

	out := buf.String()
	if got := strings.Count(out, "\n"); got != 2 {
		t.Fatalf("two requests must give two log lines, got %d:\n%q", got, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.Contains(line, "gateway openid-configuration requested path=\"") || len(line) > 400 || strings.Contains(line, "\x1b") {
			t.Fatalf("unexpected log line (%d bytes): %q", len(line), line)
		}
	}
}
