package gateway

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/PiefkePaul/mcp-oauth-gateway/internal/auth"
	"github.com/PiefkePaul/mcp-oauth-gateway/internal/config"
)

// Browser pages for upstream OAuth: the list of connections in the account
// area, starting and ending an authorization at the upstream, and the stop
// on the way through the gateway's own /authorize.

type upstreamConnectionView struct {
	RouteID      string
	DisplayName  string
	UpstreamHost string
	Connected    bool
	Account      string
	ConnectedAt  string
	Highlight    bool
	// LANOnly: the sign-in page of the service is only reachable in its
	// own network (route with an external origin).
	LANOnly bool
}

// upstreamOAuthStatusTexts are the messages the connections page shows for
// the status codes in its address. Nothing from the address is shown as is.
var upstreamOAuthStatusTexts = map[string]struct {
	text    string
	isError bool
}{
	"connected":    {"Verbindung hergestellt.", false},
	"disconnected": {"Verbindung getrennt. Die Tokens wurden im Gateway geloescht.", false},
	"denied":       {"Die Freigabe wurde beim Dienst abgelehnt oder abgebrochen.", true},
	"expired":      {"Die Anmeldung ist abgelaufen oder gehoert zu einer anderen Sitzung. Bitte erneut verbinden.", true},
	"failed":       {"Die Verbindung konnte nicht hergestellt werden. Details stehen im Gateway-Log.", true},
	"unavailable":  {"Der Dienst ist fuer die OAuth-Anmeldung gerade nicht erreichbar oder nicht passend konfiguriert. Details stehen im Gateway-Log.", true},
}

func (s *Server) upstreamOAuthRoutesFor(identity *auth.Identity) []config.Route {
	routes := []config.Route{}
	for _, route := range s.routesSnapshot() {
		if route.UsesUpstreamOAuth() && routeAccessAllowed(route, identity) {
			routes = append(routes, route)
		}
	}
	slices.SortFunc(routes, func(a, b config.Route) int {
		return strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
	})
	return routes
}

func (s *Server) upstreamOAuthRouteFor(identity *auth.Identity, routeID string) (config.Route, bool) {
	route, ok := s.routeByID(strings.TrimSpace(routeID))
	if !ok || !route.UsesUpstreamOAuth() || !routeAccessAllowed(route, identity) {
		return config.Route{}, false
	}
	return route, true
}

func upstreamHost(route config.Route) string {
	parsed, err := url.Parse(route.Upstream)
	if err != nil {
		return ""
	}
	return parsed.Host
}

func (s *Server) handleUpstreamConnections(w http.ResponseWriter, r *http.Request) {
	if !allowsReadMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	identity, err := s.authManager.CurrentIdentity(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	query := r.URL.Query()
	s.renderUpstreamConnections(w, r, identity, http.StatusOK, query.Get("status"), query.Get("route"), auth.SanitizeNext(query.Get("next")))
}

// upstreamConnectionViews lists the services with upstream OAuth that
// identity may use, each with the state of the user's own connection.
func (s *Server) upstreamConnectionViews(identity *auth.Identity) []upstreamConnectionView {
	views := []upstreamConnectionView{}
	if identity == nil {
		return views
	}
	for _, route := range s.upstreamOAuthRoutesFor(identity) {
		view := upstreamConnectionView{
			RouteID:      route.ID,
			DisplayName:  route.DisplayName,
			UpstreamHost: upstreamHost(route),
		}
		if external := routeExternalOrigin(route); external != nil {
			// The address the user signs in at, not the internal one.
			view.UpstreamHost = external.Host
			view.LANOnly = true
		}
		if token, ok := s.upstreamOAuth.userToken(route, identity.UserID); ok {
			view.Connected = true
			view.Account = token.Account
			view.ConnectedAt = time.Unix(token.ConnectedAt, 0).Format("2006-01-02 15:04")
		}
		views = append(views, view)
	}
	return views
}

// accountConnections feeds the "Verbundene Dienste" section of the account
// page, which the auth package renders.
func (s *Server) accountConnections(identity *auth.Identity) []auth.AccountConnection {
	views := s.upstreamConnectionViews(identity)
	connections := make([]auth.AccountConnection, 0, len(views))
	for _, view := range views {
		connections = append(connections, auth.AccountConnection{
			DisplayName: view.DisplayName,
			Host:        view.UpstreamHost,
			Connected:   view.Connected,
			ConnectedAt: view.ConnectedAt,
			Account:     view.Account,
			ManageURL:   upstreamOAuthConnectionsPath + "?route=" + url.QueryEscape(view.RouteID),
		})
	}
	return connections
}

func (s *Server) renderUpstreamConnections(w http.ResponseWriter, r *http.Request, identity *auth.Identity, status int, statusCode, highlightRoute, next string) {
	views := s.upstreamConnectionViews(identity)
	for i := range views {
		views[i].Highlight = views[i].RouteID == highlightRoute
	}
	data := map[string]any{
		"Title":         s.cfg.AccountPortalTitle,
		"SignedInEmail": identity.Email,
		"IsAdmin":       identity.IsAdmin,
		"CSRFToken":     s.authManager.EnsureCSRFToken(w, r),
		"Connections":   views,
		"Next":          next,
		"LANOnlyHint":   upstreamOAuthLANOnlyHintDE,
	}
	if message, ok := upstreamOAuthStatusTexts[statusCode]; ok {
		if message.isError {
			data["Error"] = message.text
		} else {
			data["Notice"] = message.text
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	renderPublicHTML(w, status, upstreamConnectionsTemplate, data)
}

func upstreamConnectionsRedirect(status, routeID string) string {
	values := url.Values{"status": {status}}
	if routeID != "" {
		values.Set("route", routeID)
	}
	return upstreamOAuthConnectionsPath + "?" + values.Encode()
}

// postedIdentity checks method, CSRF token and session of a form post.
func (s *Server) postedIdentity(w http.ResponseWriter, r *http.Request) (*auth.Identity, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return nil, false
	}
	if !s.authManager.ValidateCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return nil, false
	}
	identity, err := s.authManager.CurrentIdentity(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape(upstreamOAuthConnectionsPath), http.StatusFound)
		return nil, false
	}
	return identity, true
}

func (s *Server) handleUpstreamConnect(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.postedIdentity(w, r)
	if !ok {
		return
	}
	route, ok := s.upstreamOAuthRouteFor(identity, r.FormValue("route_id"))
	if !ok {
		http.Error(w, "unknown MCP server", http.StatusNotFound)
		return
	}
	target, err := s.upstreamOAuth.begin(r.Context(), route, identity, auth.SanitizeNext(r.FormValue("next")))
	if err != nil {
		log.Printf("upstream oauth: cannot start authorization route=%s err=%v", route.ID, err)
		s.upstreamOAuth.forgetMetadata(route.ID)
		http.Redirect(w, r, upstreamConnectionsRedirect("unavailable", route.ID), http.StatusSeeOther)
		return
	}
	// Not a 3xx: the page with the form carries "form-action 'self'", and
	// browsers apply that to a redirect after the form post as well.
	auth.RenderBrowserRedirect(w, "Weiter zu "+route.DisplayName, target)
}

func (s *Server) handleUpstreamDisconnect(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.postedIdentity(w, r)
	if !ok {
		return
	}
	route, ok := s.upstreamOAuthRouteFor(identity, r.FormValue("route_id"))
	if !ok {
		http.Error(w, "unknown MCP server", http.StatusNotFound)
		return
	}
	if err := s.upstreamOAuth.disconnect(r.Context(), route, identity.UserID); err != nil {
		log.Printf("upstream oauth: disconnect failed route=%s err=%v", route.ID, err)
		http.Redirect(w, r, upstreamConnectionsRedirect("failed", route.ID), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, upstreamConnectionsRedirect("disconnected", route.ID), http.StatusSeeOther)
}

// handleUpstreamCallback is where the upstream's authorization server
// sends the browser back to. The answer is only accepted in the browser
// session of the user who started the authorization, so a link with someone
// else's code cannot connect a foreign account to this user.
func (s *Server) handleUpstreamCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	query := r.URL.Query()
	pending := s.upstreamOAuth.takePending(query.Get("state"))
	identity, err := s.authManager.CurrentIdentity(r)
	if err != nil {
		http.Redirect(w, r, "/account/login?next="+url.QueryEscape(upstreamConnectionsRedirect("expired", "")), http.StatusSeeOther)
		return
	}
	if pending == nil || pending.UserID != identity.UserID {
		http.Redirect(w, r, upstreamConnectionsRedirect("expired", ""), http.StatusSeeOther)
		return
	}
	route, ok := s.upstreamOAuthRouteFor(identity, pending.RouteID)
	if !ok {
		http.Redirect(w, r, upstreamConnectionsRedirect("failed", ""), http.StatusSeeOther)
		return
	}
	if errCode := query.Get("error"); errCode != "" {
		log.Printf("upstream oauth: authorization refused route=%s error=%q", route.ID, errCode)
		http.Redirect(w, r, upstreamConnectionsRedirect("denied", route.ID), http.StatusSeeOther)
		return
	}
	// RFC 9207: an answer from another authorization server is not ours.
	metadata, err := s.upstreamOAuth.discover(r.Context(), route)
	if err == nil {
		iss := query.Get("iss")
		if metadata.ExactIssuer {
			// Compared as it came, without normalization (RFC 9207).
			if (iss != "" || metadata.IssParameterSupported) && iss != metadata.Issuer {
				err = errors.New("the authorization response names another issuer or none")
			}
		} else if (iss != "" || metadata.IssParameterSupported) && normalizeIssuer(iss) != metadata.Issuer {
			err = errors.New("the authorization response names another issuer")
		}
	}
	code := query.Get("code")
	if err == nil && code == "" {
		err = errors.New("the authorization response carries no code")
	}
	if err == nil {
		err = s.upstreamOAuth.complete(r.Context(), route, pending, code)
	}
	if err != nil {
		log.Printf("upstream oauth: authorization failed route=%s err=%v", route.ID, err)
		http.Redirect(w, r, upstreamConnectionsRedirect("failed", route.ID), http.StatusSeeOther)
		return
	}
	log.Printf("upstream oauth: user=%s connected route=%s", identity.UserID, route.ID)
	if pending.Next != "" {
		http.Redirect(w, r, pending.Next, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, upstreamConnectionsRedirect("connected", route.ID), http.StatusSeeOther)
}

// interceptAuthorizeForUpstream stops an MCP client's authorization request
// at the gateway when it is for a route with upstream OAuth and the signed-in
// user has no connection there yet. The user connects first and then comes
// back to the same authorization request, so adding the server in a client
// is one continuous flow.
func (s *Server) interceptAuthorizeForUpstream(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	resource := strings.TrimSpace(r.URL.Query().Get("resource"))
	if resource == "" {
		return false
	}
	route, ok := s.routeByResourceURL(resource)
	if !ok || !route.UsesUpstreamOAuth() {
		return false
	}
	identity, err := s.authManager.CurrentIdentity(r)
	if err != nil || !routeAccessAllowed(route, identity) || s.upstreamOAuth.connected(route, identity) {
		return false
	}
	next := auth.SanitizeNext(r.URL.RequestURI())
	if next == "" {
		return false
	}
	s.renderUpstreamConnections(w, r, identity, http.StatusOK, "", route.ID, next)
	return true
}

const upstreamConnectionsTemplate = `
{{define "body"}}
<div class="page-head">
  <div>
    <span class="eyebrow">Account</span>
    <h1>Verbundene Dienste</h1>
    <p class="muted" style="margin-top:.4rem;">Diese MCP-Server laufen bei einem externen Dienst und brauchen dort dein eigenes Konto. Das Gateway meldet sich einmalig per OAuth an, speichert die Tokens verschluesselt und erneuert sie selbst. MCP-Clients sehen diese Tokens nie.</p>
  </div>
  <nav class="cluster">
    <a class="btn btn-ghost btn-sm" href="/account">Account</a>
  </nav>
</div>
{{if .Notice}}<div class="callout success">{{.Notice}}</div>{{end}}
{{if .Error}}<div class="callout danger">{{.Error}}</div>{{end}}
{{if .Next}}<div class="callout">Der angefragte MCP-Server braucht zuerst eine Verbindung zum Dienst. Nach dem Verbinden geht es automatisch mit der Freigabe fuer deinen Client weiter.</div>{{end}}
{{if .Connections}}
  <div class="conn-list">
    {{range .Connections}}
      {{if or (not $.Next) .Highlight}}
      <article class="conn-card{{if .Highlight}} is-highlight{{end}}">
        <div class="conn-head">
          <div class="rrc-id">
            <h3>{{.DisplayName}}</h3>
            <div class="path">{{.UpstreamHost}}</div>
          </div>
          <p class="rrc-desc">
            {{if .Connected}}<span class="pill pill-success">Verbunden</span> seit {{.ConnectedAt}}{{if .Account}} mit <strong>{{.Account}}</strong>{{end}}
            {{else}}<span class="pill pill-neutral">Nicht verbunden</span>{{end}}
          </p>
          <div class="conn-actions">
            <form method="post" action="/account/connections/connect">
              <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
              <input type="hidden" name="route_id" value="{{.RouteID}}">
              <input type="hidden" name="next" value="{{$.Next}}">
              <button class="btn btn-primary btn-sm" type="submit"{{if .Connected}} title="Meldet dich beim Dienst neu an. Die bisherige Verbindung bleibt, bis die neue steht."{{end}}>{{if .Connected}}Neu anmelden{{else}}Verbinden{{end}}</button>
            </form>
            {{if .Connected}}
            <form method="post" action="/account/connections/disconnect">
              <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
              <input type="hidden" name="route_id" value="{{.RouteID}}">
              <details class="confirm">
                <summary class="btn btn-sm btn-danger"><span class="confirm-ask">Trennen</span><span class="confirm-cancel">Abbrechen</span></summary>
                <div class="confirm-box">
                  <p>Verbindung zu <strong>{{.DisplayName}}</strong> wirklich trennen? Der Gateway l&ouml;scht deine Tokens und widerruft sie beim Dienst. Dieser MCP-Server funktioniert f&uuml;r dich erst wieder nach erneutem Verbinden.{{if .LANOnly}} Das geht bei diesem Dienst nur aus dem LAN oder VPN.{{end}}</p>
                  <button class="btn btn-sm btn-danger" type="submit">Ja, trennen</button>
                </div>
              </details>
            </form>
            {{end}}
          </div>
        </div>{{if .Connected}}
        <p class="hint conn-note">&bdquo;Neu anmelden&ldquo; erneuert die Anmeldung beim Dienst, z.B. nach einem Konto- oder Rechtewechsel. Die bisherige Verbindung bleibt bestehen, bis die neue steht.</p>{{end}}{{if .LANOnly}}
        <p class="hint conn-note">{{$.LANOnlyHint}}</p>{{end}}
      </article>
      {{end}}
    {{end}}
  </div>
{{else}}
  <div class="empty">
    <strong>Keine Dienste</strong>
    <p class="muted">Fuer dein Konto gibt es keinen MCP-Server, der eine eigene Anmeldung bei einem externen Dienst braucht.</p>
  </div>
{{end}}
{{end}}
`
