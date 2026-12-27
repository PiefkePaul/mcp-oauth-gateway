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
}

func (u *openIDUsage) record(r *http.Request) {
	agent := loggableUserAgent(r.UserAgent())
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.seen[agent]; ok || len(u.seen) >= maxLoggedOpenIDClients {
		return
	}
	if u.seen == nil {
		u.seen = make(map[string]struct{})
	}
	u.seen[agent] = struct{}{}
	log.Printf("gateway openid-configuration requested path=%s user_agent=%q (logged once per client; see README, OAuth Standards)", r.URL.Path, agent)
}

// loggableUserAgent keeps printable ASCII only and at most 120 bytes, so a
// request cannot write line breaks or long text into the log.
func loggableUserAgent(raw string) string {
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
