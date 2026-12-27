package gateway

import (
	"log"
	"net/http"
	"strings"
	"sync"
)

// The gateway answers /.well-known/openid-configuration with its OAuth
// metadata although it is no OpenID provider. Before the path is switched
// off, the log has to show which clients still ask for it. Each distinct
// client is logged once; the cap keeps a flood of made-up names out of the
// log.
const maxLoggedOpenIDClients = 32

type openIDUsage struct {
	mu   sync.Mutex
	seen map[string]struct{}
	full bool
}

func (u *openIDUsage) record(r *http.Request) {
	agent := loggableText(r.UserAgent())
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.seen[agent]; ok || u.full {
		return
	}
	if len(u.seen) >= maxLoggedOpenIDClients {
		// From here on a missing line proves nothing, so say so once.
		u.full = true
		log.Printf("gateway openid-configuration: %d different clients logged, further ones are not logged until the next start", maxLoggedOpenIDClients)
		return
	}
	if u.seen == nil {
		u.seen = make(map[string]struct{})
	}
	u.seen[agent] = struct{}{}
	// Path and client name come from the request, without a login. Both are
	// cleaned and quoted so that a request cannot forge or flood log lines.
	log.Printf("gateway openid-configuration requested path=%q user_agent=%q (logged once per client; see README, OAuth Standards)", loggableText(r.URL.Path), agent)
}

// loggableText keeps printable ASCII only and at most 120 bytes, so a
// request cannot write line breaks, control characters or long text into the
// log.
func loggableText(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 120; i++ {
		if c := raw[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "(none)"
	}
	return b.String()
}
