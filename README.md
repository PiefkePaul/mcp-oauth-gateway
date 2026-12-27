# MCP OAuth Gateway

[![Test](https://git.scholz-cloud.de/Scholz/mcp-oauth-gateway/actions/workflows/test.yml/badge.svg?branch=main)](https://git.scholz-cloud.de/Scholz/mcp-oauth-gateway/actions?workflow=test.yml)

Ein zentraler OAuth-geschuetzter Reverse-Proxy fuer mehrere HTTP-basierte MCP-Server hinter einer gemeinsamen Domain.

## Architektur

Ein typisches Zielbild ist:

- Ein Reverse-Proxy leitet `https://mcp.example.com` komplett an den Gateway-Container weiter.
- Der Gateway fungiert gleichzeitig als OAuth Authorization Server und als geschuetzter Resource Server fuer mehrere MCP-Endpunkte.
- Jeder MCP-Server laeuft intern weiterhin als eigener Container und wird per Pfad angesprochen.

Beispiel:

- `https://mcp.example.com/n8n/mcp` -> Gateway -> `http://n8n-mcp:3000/mcp`
- `https://mcp.example.com/portainer/mcp` -> Gateway -> `http://portainer-mcp:8080/mcp`

Wichtig:

- Die oeffentliche MCP-URL ist `https://mcp.example.com/<route>/mcp`
- Fuer Clients ohne MCP-Unterstuetzung gibt es pro Route einen OpenAPI-Adapter unter `https://mcp.example.com/<route>/openapi.json`
- Nicht nur `https://mcp.example.com/<route>`
- Die zugehoerige Protected-Resource-Metadata liegt unter:
- `https://mcp.example.com/.well-known/oauth-protected-resource/<route>/mcp`
- Zusaetzlich antwortet `https://mcp.example.com/.well-known/oauth-protected-resource` als Gateway-weite Fallback-Metadata fuer Clients wie Open WebUI, die Root-Discovery nutzen.
- Open WebUI muss den Gateway aus seinem eigenen Container erreichen koennen. Wenn Open WebUI in Docker laeuft, ist `localhost` meistens der Open-WebUI-Container selbst; nutze dann die NAS-IP, die oeffentliche HTTPS-Domain oder ein gemeinsames Docker-Netz.
- Fuer OAuth-Redirects sollte Open WebUI `WEBUI_URL` auf seine oeffentliche HTTPS-URL gesetzt haben. Falls du in einem privaten LAN bewusst eine HTTP-Redirect-URI nutzen musst, erlaube deren Origin explizit mit `MCP_GATEWAY_ALLOWED_REDIRECT_ORIGINS`, z.B. `http://openwebui.internal:8080`. Die Redirect-Regeln gelten nicht nur bei der Registrierung: Nimmst du eine Origin spaeter wieder aus der Liste, lehnt das Gateway jeden gespeicherten Client mit einer HTTP-Redirect-URI unter dieser Origin an `/authorize` und `/token` mit `invalid_client` ab; bereits ausgestellte Access-Tokens dieses Clients gelten sofort nicht mehr. Der Client muss sich dann mit seiner aktuellen (HTTPS-)Adresse neu registrieren, in Open WebUI ueber "Register Client" in der Verbindung.
- Registrierte OAuth-Clients stehen im Admin-Bereich unter "Benutzer" im Abschnitt "OAuth-Clients", mit Redirect-URIs, Zahl der Nutzer und Tokens. Abgelehnte Clients sind markiert. Loeschen beendet alle Anmeldungen ueber diesen Client.

## Features

- Ein OAuth-Server fuer mehrere MCP-Server
- Dynamische Client-Registrierung
- RFC-7591 Dynamic Client Registration mit RFC-7592 Client Configuration Endpoint
- Authorization Code Flow mit PKCE
- OAuth-Clients ohne Secret sowie confidential clients mit `client_secret_post` oder `client_secret_basic`
- Resource-bound Bearer Tokens
- Upstream OAuth: Routen zu MCP-Servern, die selbst per OAuth geschuetzt sind (z.B. gehostete Dienste), mit eigener Anmeldung je Nutzer und automatischer Token-Erneuerung
- Account-Portal mit lokalem Benutzer-Store
- Oeffentliches MCP-Katalog-Dashboard unter `/` und Gateway-Dokumentation unter `/docs`
- Admin-Dashboard unter `/admin`
- Routen im laufenden Betrieb erstellen, bearbeiten und loeschen
- Benutzer, Gruppen, Gruppenmitgliedschaften und Admin-Rollen im Dashboard verwalten
- Eigene Account-Seite mit Passwortwechsel und Logout
- Zweiter Faktor per Authenticator-App (TOTP) mit Wiederherstellungscodes, optional Pflicht fuer Admins oder alle
- Pro Route Zugriffsregeln setzen: public, restricted oder admin-only
- Private Routen aus dem oeffentlichen Katalog ausblenden
- Routenliste als JSON fuer angemeldete Clients unter `/account/routes` (auch private Routen, die der Aufrufer nutzen darf)
- Routen-Konfiguration importieren und exportieren
- Deployment-Metadaten wie `MCP_HTTP_SESSION_MODE` oder interne Upstream-Env-Werte pro Route speichern
- Optionales Docker-Management fuer HTTP-MCP-Container aus bestehenden Images
- Native STDIO-MCP-Routen ohne zusaetzlichen Adapter-Container
- Optionaler STDIO-Installer fuer Uploads, HTTPS-Downloads und GitHub-Releases mit verschluesselten Env-Secrets
- Optionaler, abgesicherter Artefakt-Build: Upload oder HTTPS/GitHub-Release-Download mit SHA-256-Pruefung und generiertem Dockerfile
- OpenAPI-3.x-Routen, die Operationen aus einer OpenAPI-Spec als MCP-Tools bereitstellen
- MCP-zu-OpenAPI-Adapter pro Route, damit MCP-Tools auch als OpenAPI-Operationen nutzbar sind
- Verwaltete Docker-Deployments im Dashboard anlegen, starten, stoppen und entfernen
- Verschluesselter Auth-Store auf Volume
- Reverse-Proxy mit Header-Injektion pro Route
- Bootstrap-Admin ohne offenen Self-Signup

## Wichtige Umgebungsvariablen

- `MCP_GATEWAY_PUBLIC_BASE_URL`
- `MCP_GATEWAY_AUTH_MASTER_KEY`
- `MCP_GATEWAY_ROUTES_PATH`
- `MCP_GATEWAY_ALLOW_SELF_SIGNUP`
- `MCP_GATEWAY_BOOTSTRAP_EMAIL`
- `MCP_GATEWAY_BOOTSTRAP_PASSWORD`
- `MCP_GATEWAY_ALLOWED_EMAILS`
- `MCP_GATEWAY_ALLOWED_EMAIL_DOMAINS`
- `MCP_GATEWAY_ALLOWED_REDIRECT_ORIGINS`
- `MCP_GATEWAY_TRUSTED_PROXIES` (optional, IPs/CIDRs der Reverse Proxies; leer = Loopback und private Netze)
- `MCP_GATEWAY_CLIENT_IP_HEADER` (optional, z.B. `CF-Connecting-IP` hinter Cloudflare)
- `MCP_GATEWAY_REFRESH_TOKEN_REUSE_GRACE` (Standard `30s`)
- `MCP_GATEWAY_ALLOW_UNBOUND_TOKENS` (Standard `false`)
- `MCP_GATEWAY_ALLOW_UNBOUND_PERSONAL_TOKENS` (Standard `true`, als Uebergang)
- `MCP_GATEWAY_LAZY_CLIENT_REGISTRATION` (`off`, `allowlist` oder `open`, Standard `allowlist`)
- `MCP_GATEWAY_REQUIRE_2FA` (`off`, `admins` oder `all`, Standard `off`; siehe "Zweiter Faktor")
- `MCP_GATEWAY_SESSION_TTL` (Dauer einer Browser-Sitzung, Standard `720h`), `MCP_GATEWAY_ADMIN_SESSION_TTL` (Dauer fuer Admins, Standard `168h`) und `MCP_GATEWAY_ADMIN_RECONFIRM_AFTER` (Standard `12h`, `off` schaltet ab; siehe "Browser-Sitzungen")
- `MCP_GATEWAY_ACCESS_LOG` (Query-Werte werden bis auf wenige unkritische Parameter als `REDACTED` geloggt)
- `MCP_GATEWAY_DOCKER_MANAGEMENT_ENABLED`
- `MCP_GATEWAY_DOCKER_HOST`
- `MCP_GATEWAY_DOCKER_NETWORKS`
- `MCP_GATEWAY_DOCKER_RESTART_POLICY`
- `MCP_GATEWAY_BUILD_ENABLED`
- `MCP_GATEWAY_BUILD_MAX_ARTIFACT_MB`
- `MCP_GATEWAY_BUILD_ALLOWED_DOWNLOAD_HOSTS`
- `MCP_GATEWAY_BUILD_ALLOW_ANY_DOWNLOAD_HOST`
- `MCP_GATEWAY_BUILD_DEFAULT_BASE_IMAGE`
- `MCP_GATEWAY_BUILD_ALLOWED_BASE_IMAGES`
- `MCP_GATEWAY_STDIO_INSTALL_ENABLED`
- `MCP_GATEWAY_STDIO_STORE_DIR`
- `MCP_GATEWAY_STDIO_MAX_ARTIFACT_MB`
- `MCP_GATEWAY_STDIO_ALLOWED_DOWNLOAD_HOSTS`
- `MCP_GATEWAY_STDIO_ALLOW_ANY_DOWNLOAD_HOST`
- `MCP_GATEWAY_HEALTHCHECK_ENABLED` (Standard `true`)
- `MCP_GATEWAY_HEALTHCHECK_INTERVAL` (Standard `5m`)
- `MCP_GATEWAY_STDIO_SESSION_IDLE_TIMEOUT` (Standard `30m`)
- `MCP_GATEWAY_STDIO_MAX_SESSIONS_PER_AGENT` (Standard `8`)
- `MCP_GATEWAY_STDIO_MAX_SESSIONS_PER_ROUTE` (Standard `64`)
- `MCP_GATEWAY_OPENAPI_STORE_DIR`
- `MCP_GATEWAY_ROUTE_SECRETS_FILE` (optional, Datei mit den Upstream-Bearern der Routen; leer = aus)
- `MCP_GATEWAY_ROUTE_SECRETS_RELOAD` (Standard `10s`, mindestens `1s`)
- `MCP_GATEWAY_ROUTE_SECRETS_STRICT` (Standard `false`)
- `MCP_GATEWAY_ROUTE_SECRETS_HINT` (optional, Hinweis im Routen-Formular, wo der Wert gepflegt wird; `{route_id}` und `{key}` werden ersetzt)
- `MCP_GATEWAY_SECRET_BROKER_URL` (optional, Endpunkt eines Token-Brokers fuer Routen-Bearer, z. B. `http://192.168.178.254:40081/api/route-secret`; braucht `MCP_GATEWAY_ROUTE_SECRETS_FILE`)
- `MCP_GATEWAY_SECRET_BROKER_TOKEN` (Client-Token fuer den Broker; darf dort nur Routen-Bearer setzen)
- `MCP_GATEWAY_SECRET_BROKER_TIMEOUT` (Standard `20s`), `MCP_GATEWAY_SECRET_BROKER_DELAY` (Standard `5m`, nur Anzeige: bis wann der Wert ueblicherweise in der Datei steht)

Der Master-Key muss genau 32 Bytes nach Base64-, Base64URL- oder Hex-Decoding ergeben.

### Agenten und Refresh-Tokens

Jeder OAuth-Login (Authorization-Code-Flow) bildet einen eigenen Grant. Refresh-Tokens bleiben im selben Grant, sodass ein Client ueber Token-Rotation hinweg derselbe Agent bleibt. Zwei Rechner mit eigenem Login sind zwei Agenten; mehrere Prozesse, die sich einen Login teilen (z.B. mehrere Terminals auf einem Rechner), sind ein Agent. Jeder persoenliche Bearer-Token ist ein eigener Agent.

Refresh-Tokens werden bei jeder Nutzung rotiert. Damit mehrere Prozesse mit demselben Login gleichzeitig erneuern koennen, bleibt ein rotiertes Refresh-Token fuer `MCP_GATEWAY_REFRESH_TOKEN_REUSE_GRACE` gueltig (Standard 30 Sekunden). Jede Nutzung in diesem Fenster stellt neue Tokens im selben Grant aus. Wird ein rotiertes Token danach noch einmal vorgelegt, gilt es als gestohlen: der Gateway widerruft alle Tokens dieses Logins, und der Client muss sich neu anmelden (OAuth 2.1, Abschnitt 4.3.1). Dasselbe passiert, wenn ein Autorisierungscode ein zweites Mal eingeloest wird.

### Bindung der Tokens an einen MCP-Server

Ein OAuth-Token gilt nur fuer den einen MCP-Server, fuer den es ausgestellt wurde (`resource`-Parameter nach RFC 8707). Ein Token fuer `/camoufox/mcp` funktioniert nicht auf `/portainer/mcp`. Clients nach aktueller MCP-Spezifikation senden `resource` selbst. Sendet ein Client keinen oder nur die Basis-URL des Gateways, waehlt der Nutzer den Server auf der Zustimmungsseite aus. Bereits ausgestellte Tokens ohne Bindung werden nach dem Update abgelehnt, die betroffenen Clients melden sich einmal neu an.

`MCP_GATEWAY_ALLOW_UNBOUND_TOKENS=true` stellt das alte Verhalten wieder her (Tokens ohne `resource` gelten auf allen Routen). Nur als Uebergang gedacht.

Persoenliche Bearer-Tokens aus dem Konto-Portal gelten nur auf den Routen, die beim Erstellen angekreuzt wurden (mindestens eine, eine Option "alle" gibt es nicht). Tokens aus der Zeit davor haben keine Routenliste und gelten weiter auf allen Routen des Nutzers, solange `MCP_GATEWAY_ALLOW_UNBOUND_PERSONAL_TOKENS=true` ist; die Kontoseite markiert sie als "alle Routen (alter Token)". Empfohlener Ablauf: alte Tokens durch neue mit Routenauswahl ersetzen, dann den Schalter auf `false` setzen. Danach werden Tokens ohne Routenliste abgelehnt.

Admins sehen im Admin-Bereich unter Benutzer, Details, die Bearer-Tokens eines Nutzers mit Name, Routen, Erstellung, Ablauf und letzter Nutzung und koennen einzelne widerrufen. Den Token selbst zeigt die Seite nie, im Store liegt nur sein Hash. Tokens ohne Routenliste sind dort markiert; so laesst sich vor dem Umstellen des Schalters pruefen, wer noch einen alten Token hat.

Ein Passwortwechsel und ein Passwort-Reset durch einen Admin beenden alle Browser-Sitzungen und alle OAuth-Logins des Nutzers. Persoenliche Bearer-Tokens werden mit widerrufen, wenn das vorbelegte Ankreuzfeld gesetzt bleibt.

### Browser-Sitzungen

Eine Browser-Sitzung gilt `MCP_GATEWAY_SESSION_TTL` lang (Standard 30 Tage), die eines Admins hoechstens `MCP_GATEWAY_ADMIN_SESSION_TTL` (Standard 7 Tage; ein groesserer Wert als die allgemeine Dauer wirkt nicht). Die kuerzere Dauer gilt auch fuer ein Konto, das erst nach der Anmeldung Admin wurde. Die Dauer zaehlt ab der Anmeldung und verlaengert sich nicht durch Nutzung.

Der Admin-Bereich (`/admin`) verlangt bei Konten mit zweitem Faktor zusaetzlich eine Bestaetigung, die hoechstens `MCP_GATEWAY_ADMIN_RECONFIRM_AFTER` alt ist (Standard 12 Stunden, `off` schaltet das ab). Ist sie aelter, fuehrt der Admin-Bereich auf `/account/confirm`; dort genuegt ein Code aus der App, ein Wiederherstellungscode oder der Passkey, danach geht es zur aufgerufenen Seite zurueck. Ein Formular, das in diesem Moment abgeschickt wurde, wird nicht ausgefuehrt und muss nach der Bestaetigung wiederholt werden. Admin-Konten ohne zweiten Faktor werden nicht gefragt; wer das ausschliessen will, setzt `MCP_GATEWAY_REQUIRE_2FA=admins`.

Ueber HTTPS heisst das Sitzungs-Cookie `__Host-mcp_gateway_session`. Der Browser nimmt ein solches Cookie nur von genau diesem Host an, eine Nachbar-Subdomain kann also keines unterschieben. Bei direktem Zugriff ohne HTTPS (z. B. `http://nas:40013` im LAN) heisst es weiter `mcp_gateway_session`. Sitzungen aus der Zeit vor dem Praefix gelten ueber HTTPS nicht mehr: Nach dem Update melden sich alle einmal neu an.

### Zweiter Faktor (Authenticator-App)

Jedes Konto kann unter `/account/2fa` einen zweiten Faktor einrichten: einen zeitbasierten Code aus einer Authenticator-App (TOTP nach RFC 6238, 6 Stellen, 30 Sekunden, SHA-1). Die Seite zeigt einen QR-Code und den Schluessel zum Abtippen; aktiv wird der Faktor erst, wenn ein Code aus der App und das Passwort stimmen. Danach gibt es zehn Wiederherstellungscodes, die nur einmal angezeigt und nur als Hash gespeichert werden. Jeder ersetzt einmal den Code aus der App.

Die Anmeldung im Browser hat dann zwei Schritte. Nach dem Passwort gibt es noch keine Sitzung, sondern einen Zwischenstand, der 5 Minuten gilt und nach 5 falschen Codes endet. Erst der Code macht daraus eine Sitzung; eine laufende Autorisierung (`next`) geht danach weiter. Ein Code gilt einmal, die Uhr darf um einen Schritt (30 Sekunden) abweichen. Falsche Codes zaehlen in dieselbe Login-Bremse wie falsche Passwoerter, und ein richtiges Passwort setzt den Zaehler nicht zurueck, solange der zweite Schritt fehlt. Zusaetzlich zaehlt das Gateway falsche Codes am Konto selbst, im Auth-Store: nach 10 falschen Codes in 15 Minuten nimmt das Konto 15 Minuten lang keinen Code an, auch keinen richtigen, egal von welcher Adresse. Dieser Zaehler uebersteht einen Neustart. Aussperren kann damit nur, wer das Passwort oder eine Sitzung des Kontos hat. Fuer die Login-Bremse zaehlt bei IPv6 das /64-Netz, nicht die einzelne Adresse.

`MCP_GATEWAY_REQUIRE_2FA` legt fest, wer einen zweiten Faktor haben muss:

- `off` (Standard): niemand, einrichten darf ihn jeder.
- `admins`: alle Admin-Konten.
- `all`: alle Konten.

Ein Konto, das einen Faktor haben muss und keinen hat, richtet ihn bei der naechsten Anmeldung ein, bevor es eine Sitzung bekommt. Bestehende Sitzungen solcher Konten gelten ab dem Umschalten nicht mehr. Ein unbekannter Wert verhindert den Start. Empfohlene Reihenfolge: mit `off` ausrollen, alle Admins richten ihren Faktor ein, dann auf `admins` stellen. Wer die Reihenfolge umdreht, laesst den Faktor von demjenigen einrichten, der sich als Erster mit dem Passwort anmeldet.

Passwort aendern, Bearer Token erstellen, neue Wiederherstellungscodes und das Entfernen des Faktors verlangen bei Konten mit Faktor eine frische Bestaetigung: Liegt die letzte Pruefung des zweiten Faktors in dieser Sitzung mehr als 10 Minuten zurueck, fragt das Formular nach einem Code.

Der zweite Faktor schuetzt die Anmeldung im Browser. Bereits ausgestellte OAuth-Tokens und persoenliche Bearer-Tokens fragen nicht nach einem Code; sie entstehen nur aus einer Sitzung, die den zweiten Schritt hinter sich hat. Der Schluessel der App liegt im verschluesselten Auth-Store, nicht als Hash, weil das Gateway ihn zum Pruefen braucht.

Geraet weg:

1. Mit dem anderen Faktor anmelden, falls App und Passkey eingerichtet sind, oder einen Wiederherstellungscode im zweiten Schritt eingeben. Danach unter `/account/2fa` den verlorenen Faktor entfernen und neu einrichten. So zieht man auch auf ein neues Handy um.
2. Ohne Codes: ein Admin setzt den Faktor im Dashboard unter "Nutzer", "Passwort und Konto" zurueck. Das meldet den Nutzer ab; ist der Faktor Pflicht, richtet er bei der naechsten Anmeldung einen neuen ein.
3. Notfall, wenn kein Admin mehr hineinkommt: im Stack `MCP_GATEWAY_BOOTSTRAP_EMAIL` auf eine neue Adresse und `MCP_GATEWAY_BOOTSTRAP_PASSWORD` setzen und den Container neu starten. Das Gateway legt beim Start ein neues Admin-Konto an; damit laesst sich der Faktor des alten Kontos zuruecksetzen. Ist der Faktor fuer Admins Pflicht, richtet das neue Konto bei der ersten Anmeldung selbst einen ein. Wer die Stack-Datei aendern kann, kommt also am zweiten Faktor vorbei; der Zugriff auf Portainer und die NAS ist entsprechend zu schuetzen.

### Zweiter Faktor (Passkey)

Neben oder statt der Authenticator-App kann ein Konto unter `/account/2fa` Passkeys einrichten (WebAuthn). Ein Passkey liegt auf dem Geraet, im Passwortmanager oder auf einem Sicherheitsschluessel und wird dort mit PIN, Fingerabdruck oder Gesicht freigegeben. Er ist ein zweiter Faktor: Er ersetzt den Code aus der App, nicht das Passwort. Eine Anmeldung ganz ohne Passwort gibt es nicht.

- Ein Passkey gilt nur fuer den Hostnamen aus `MCP_GATEWAY_PUBLIC_BASE_URL` und nur ueber HTTPS (oder `localhost`). Der Name kommt immer aus der Konfiguration, nie aus dem `Host`-Header einer Anfrage. Aendert sich der Hostname, gelten die alten Passkeys nicht mehr.
- Das Gateway verlangt bei jeder Verwendung die Nutzerpruefung am Geraet (`userVerification: required`). Ein Schluessel, der nur angetippt wird, reicht nicht.
- Einrichten braucht das Passwort und, wenn das Konto schon einen Faktor hat, dessen frische Bestaetigung. Je Konto bis zu 10 Passkeys mit Name, Datum der Einrichtung und der letzten Verwendung; jeder laesst sich einzeln entfernen.
- Im zweiten Anmeldeschritt stehen beide Wege nebeneinander: Passkey oder Code. Wiederherstellungscodes gelten fuer das Konto, egal welcher Faktor eingerichtet ist. Es gibt sie beim ersten Faktor; kommt ein weiterer dazu, bleiben sie, und sie verschwinden erst mit dem letzten Faktor.
- Die frische Bestaetigung fuer Passwort, Tokens und Faktoren geht bei Konten mit Passkey ueber den Knopf "Mit Passkey bestaetigen".
- Ist ein zweiter Faktor Pflicht (`MCP_GATEWAY_REQUIRE_2FA`), darf er bei der Einrichtung in der Anmeldung auch ein Passkey sein. Ein Admin-Reset entfernt App, Passkeys und Codes zusammen.
- Jede Anfrage an den Passkey (Challenge) gilt 5 Minuten, genau einmal und nur fuer die Anmeldung oder Sitzung, die sie angefordert hat. Laeuft der Zaehler eines Passkeys rueckwaerts, was auf eine Kopie des Schluessels hindeutet, lehnt das Gateway ab.
- Die Passkey-Seiten laden als einzige ein Skript, `/account/passkey.js` vom Gateway selbst. Nur diese Seiten erlauben per Content-Security-Policy `script-src 'self'`; Inline-Skripte bleiben ueberall verboten.
- Gespeichert wird im verschluesselten Auth-Store nur der oeffentliche Schluessel samt Zaehler. Der private Schluessel verlaesst das Geraet nie.

Passkeys, die ein Passwortmanager oder ein Geraetekonto synchronisiert, sind so sicher wie dieses Konto. Wer das nicht will, nimmt einen Sicherheitsschluessel.

### Clients ohne Registrierung

Eine unbekannte `client_id` am Authorization-Endpoint wird nur dann ohne vorherige Registrierung akzeptiert, wenn die Redirect-URI unter einer Origin aus `MCP_GATEWAY_ALLOWED_REDIRECT_ORIGINS` liegt (`MCP_GATEWAY_LAZY_CLIENT_REGISTRATION=allowlist`). Das betrifft Clients mit fest eingetragener Client-ID, z.B. Open WebUI: dessen Origin (auch eine HTTPS-Origin) muss dort stehen. Alle anderen Clients registrieren sich ueber `/register` und bekommen sonst `invalid_client`. `off` schaltet das Verhalten ganz ab, `open` akzeptiert wie frueher jede gueltige Redirect-URI.

Redirect-URIs muessen HTTPS nutzen oder auf Loopback zeigen (`localhost`, `127.0.0.1`, `[::1]`), duerfen kein Fragment und keine Benutzerangabe enthalten. Bei Loopback-Redirects ist der Port frei, damit native Clients einen zufaelligen Port nutzen koennen. Autorisierungsantworten tragen den Parameter `iss` (RFC 9207).

## Sicherheit

Der Gateway steht typischerweise offen im Internet und schuetzt Server, die viel duerfen. Ein Admin-Konto kann ueber STDIO-Routen und Managed Deployments Programme starten; mit gemountetem `docker.sock` entspricht das Root auf dem Host. Entsprechend:

- **Login-Schutz:** Nach 5 falschen Passwoertern fuer dasselbe Konto vom selben Client ist dieser 5 Minuten gesperrt. Dazu kommen Obergrenzen pro Konto (30 Fehlversuche in 15 Minuten, egal von wo) und pro Client (50). Fehlversuche, Sperren und erfolgreiche Logins stehen im Log (`login failed`, `login throttled`, `login succeeded`). Die Obergrenze pro Konto ist eine bewusste Abwaegung: wer die E-Mail-Adresse kennt, kann mit rund 2 Fehlversuchen pro Minute neue Logins dieses Kontos blockieren. Bestehende Sitzungen und Tokens laufen weiter. Wer das nicht hinnehmen will, schuetzt `/account/login` zusaetzlich am Reverse Proxy (z.B. Rate-Limit oder Zugriffsregel). Die Zaehler liegen im Speicher, hoechstens 20000. Ist die Tabelle voll, fallen zuerst abgelaufene Eintraege weg, dann die schwaechsten (nicht gesperrt, am weitesten von ihrer eigenen Grenze entfernt, aelteste); laufende Sperren zuletzt. Eine einfache Flut erfundener Konten oder Adressen leert damit nicht mehr die Zaehler eines angegriffenen Kontos. Ausnahmslos gilt das nicht: Niedrige Zaehlerstaende und sehr teure Fluten (Zehntausende Anfragen in Minuten) koennen einen Zaehler weiter verdraengen.
- **Client-Adresse hinter Proxies:** Damit die Sperre den Angreifer trifft und nicht alle Nutzer, muss der Gateway die echte Client-Adresse kennen. `X-Forwarded-For` wird nur von vertrauenswuerdigen Proxies geglaubt (`MCP_GATEWAY_TRUSTED_PROXIES`, Standard: Loopback und private Netze). Hinter Cloudflare zusaetzlich `MCP_GATEWAY_CLIENT_IP_HEADER=CF-Connecting-IP` setzen, sonst zaehlt die Adresse des Cloudflare-Knotens. Der Standard ist weit gefasst: ist der Gateway auch direkt aus dem LAN oder ueber einen veroeffentlichten Port erreichbar, kann ein Client dort `X-Forwarded-For` frei setzen und die Sperre pro Adresse umgehen (die Sperre pro Konto greift weiter). In dem Fall `MCP_GATEWAY_TRUSTED_PROXIES` auf die Adresse des Reverse Proxy einschraenken.
- **OAuth-Zustimmung:** Die Seite zeigt, an welchen Host der Zugang uebergeben wird. Der Client-Name ist frei waehlbar und kein Beweis. Unbekannte Ziele ablehnen.
- **Client-Registrierung:** `/register` ist offen (das verlangt MCP), aber begrenzt: 30 Registrierungen pro Minute und Client, hoechstens 2000 Clients mit zusammen hoechstens 8 KiB Metadaten je Client; ungenutzte Clients werden bei Bedarf entfernt. Unbekannte Client-IDs an `/authorize` werden erst gespeichert, wenn ein Nutzer angemeldet ist.
- **Sessions:** Eine Passwortaenderung meldet alle anderen Browser-Sessions ab, ein Admin-Reset alle. OAuth-Tokens und Bearer Tokens bleiben gueltig und werden unter "Geraete" bzw. "Bearer Tokens" widerrufen.
- **Keine fremden Quellen in den Seiten:** Die Schriften (IBM Plex, SIL Open Font License 1.1) liegen im Binary und kommen vom Gateway selbst unter `/account/fonts/`. Die Content-Security-Policy aller Seiten nennt keinen anderen Host mehr; frueher luden die Seiten die Schriften von Google Fonts.
- **Tokens im Auth-Store nur als Hash:** Sitzungstokens, Autorisierungscodes, Access- und Refresh-Tokens stehen im Auth-Store nur als SHA-256-Hash, wie schon die persoenlichen Bearer-Tokens. Wer Store und Master-Key in die Hand bekommt, kann damit keine laufende Anmeldung uebernehmen. Ein Store aus einer aelteren Version wird beim Start umgerechnet, niemand wird abgemeldet. Im Klartext bleiben dort, weil das Gateway die Werte selbst vorlegen oder zurueckgeben muss: Client-Secrets und Registration-Access-Tokens der OAuth-Clients, TOTP-Schluessel, Zugangsdaten der Routen und die Upstream-Tokens der Nutzer. **Rollback:** Ein aelteres Image kennt die Hashes nicht; mit dem umgerechneten Store waeren dort alle Sitzungen und OAuth-Anmeldungen ungueltig. Fuer ein Rollback deshalb die vor dem Update gesicherte `auth-store.enc` zurueckspielen.
- **Zugangsdaten in `forward_headers`:** Werte von Headern, deren Name `authorization`, `token`, `secret`, `password`, `key` oder `cookie` enthaelt, wandern beim Speichern und beim Start in den verschluesselten Auth-Store. In `routes.yaml`, im Export und im Dashboard steht dann nur `{gateway-secret}`. Wer eine `routes.yaml` mit diesem Marker auf einen Gateway mit anderem Auth-Store importiert, muss den Wert neu eintragen. **Vor dem ersten Start mit dieser Version** eine vollstaendige Kopie der `routes.yaml` sichern (nur fuer den Betreiber lesbar, sie enthaelt die Zugangsdaten im Klartext): aeltere Versionen kennen den Marker nicht und wuerden ihn woertlich an den Upstream senden, ein Rollback braucht also die alte Datei.
- **STDIO-Prozesse** erben die Umgebung des Gateways ohne dessen eigene `MCP_GATEWAY_*`-Variablen, also ohne Master-Key und Bootstrap-Passwort.
- **Oeffentliche Endpunkte** (`/?format=json`, `/<route>`, `/healthz`) nennen keine Upstream-Adressen und keine Betriebsdetails mehr; Admins sehen die Upstream-Adresse weiterhin.
- **Routenliste `/account/routes`:** nur mit Anmeldung, nur Routen, die der Aufrufer nutzen darf, ohne Zugangsdaten. Wer einen alten gateway-weiten persoenlichen Token ohne Routenliste (oder mit `MCP_GATEWAY_ALLOW_UNBOUND_TOKENS=true` einen ungebundenen OAuth Token) besitzt, erfaehrt damit Namen, Pfade und Status aller Routen seines Nutzers, auch der privaten. Das ist gewollt, heisst aber: solche Tokens nur Diensten geben, die diese Liste kennen duerfen.
- **Empfehlungen fuer den Betrieb:** `docker.sock` nur mounten, wenn Managed Deployments wirklich genutzt werden. Den Container-Port nicht zusaetzlich am Host veroeffentlichen, wenn ein Reverse Proxy davor steht. Upstream-MCP-Server nur im internen Netz des Gateways erreichbar machen. Routen zu maechtigen Servern (Portainer, Shell, GitHub) auf `mode: admin` oder `restricted` stellen. Images auf feste Versionen statt `latest` pinnen. Master-Key und Bootstrap-Passwort nie in Wikis oder Tickets ablegen.

## Deployment

1. Lege die Routen in `/config/routes.yaml` ab.
2. Starte den Container mit einem persistenten `/data`-Volume.
3. Leite in deinem Reverse-Proxy den kompletten Host `mcp.example.com` auf `http://<gateway-host>:8080`.
4. Die internen MCP-Container muessen im selben Docker-Netz wie der Gateway erreichbar sein.

Wenn `/config/routes.yaml` beim Start fehlt, erstellt der Gateway automatisch eine leere Datei mit `routes: []`. Das `/config`-Volume muss trotzdem les- und schreibbar sein, damit das Dashboard Routen speichern kann.

Ein Compose-Beispiel liegt in [docker-compose.example.yaml](docker-compose.example.yaml).

### Betrieb als Portainer-Stack

Der Gateway laeuft auch als Stack in Portainer. Das Compose-Beispiel gilt weiter, mit diesen Unterschieden:

- **Absolute Pfade.** Portainer legt die Stack-Datei in seinem eigenen Datenordner ab (`/data/compose/<ID>/v<N>/`) und arbeitet von dort. Relative Bind-Mounts wie `./config` zeigen dann in diesen Ordner, nicht in deinen Projektordner. Alle Bind-Mounts, `env_file`-Pfade und Secrets-Dateien deshalb absolut angeben (`/pfad/zum/gateway/config:/config`).
- **Kein `build:`.** Im Stack ein fertiges Image mit festem Tag eintragen, zum Beispiel `sha-<kurz>`. `latest` macht einen Rollback unmoeglich, weil der vorige Stand keinen Namen mehr hat.
- **Nur ein Verwalter.** Ein Compose-Projekt, das als Stack uebernommen wurde, nur noch in Portainer aendern (Stack-Editor oder API). Ein `docker compose up` im alten Projektordner arbeitet mit einer veralteten Datei und stellt deren Stand wieder her.
- **Gleicher Projektname bei der Uebernahme.** Heisst der Stack wie das bisherige Compose-Projekt, bleiben Netze und benannte Volumes erhalten; Portainer erstellt nur die Container neu.

**Update auf ein neues Image:**

1. Laufenden Tag pruefen und notieren (das ist der Rollback-Tag). `config/routes.yaml` und `data/auth-store.enc` sichern, die Stack-Datei aus dem Editor kopieren. Ob Portainer die vorige Fassung der Stack-Datei aufhebt, haengt von Edition und Version ab; darauf nicht verlassen.
2. Neues Image auf dem Docker-Host ziehen: `docker pull <registry>/mcp-oauth-gateway:sha-<kurz>`.
3. Im Stack-Editor den Tag aendern und „Update the stack“ waehlen.
4. Pruefen: `GET /healthz` liefert 200, im Log steht `health check finished reachable=… routes=…`, der Container laeuft mit dem neuen Image und ohne Neustarts.

Rollback: denselben Weg mit dem notierten Tag. Fuer einen Wechsel hinter die Umstellung auf den Nicht-Root-Nutzer gilt zusaetzlich der Abschnitt zur Container-Haertung unten.

Stolperfallen aus dem Betrieb:

- **„Re-pull image“ gilt fuer den ganzen Stack.** Enthaelt der Stack Images, die nur lokal existieren (auf dem Host gebaut, ohne Registry), bricht das Update mit `pull access denied` ab und aendert nichts. Dann das neue Gateway-Image wie in Schritt 2 vorher von Hand ziehen und den Stack ohne Re-pull aktualisieren. Sauberer ist es, lokal gebaute Images in eine Registry zu schieben.
- **Ein Stack-Update kann alle Container des Stacks neu erstellen**, nicht nur den geaenderten Dienst. Liegen die MCP-Server im selben Stack wie der Gateway, sind sie beim Update fuer einige Sekunden weg. Laufende MCP-Sitzungen der Clients brechen dabei ab. Ein `docker compose up -d --no-deps mcp-oauth-gateway` gibt es in Portainer nicht; wer nur den Gateway tauschen will, legt ihn in einen eigenen Stack.
- **Portainer ueber den Gateway umbauen: nur mit Vorsicht.** Laeuft ein Portainer-MCP-Server als Route hinter diesem Gateway, wird bei einem Stack-Update ueber diese Route der Gateway (oder der Reverse Proxy davor) mitten im eigenen Aufruf neu erstellt. Die Antwort kann dabei verloren gehen, obwohl das Update durchlaeuft. In der Praxis kam sie bei einem Update, das nur den Gateway-Container tauscht, an. Wer diesen Weg nutzt: immer die ganze, frisch geholte Stack-Datei senden, ohne Re-pull und ohne Prune, und nach einem Abriss nicht blind wiederholen, sondern erst Stack-Datei und laufendes Image pruefen. Vorher den Rueckweg klaeren: Startet der Gateway nach dem Update nicht, ist auch die MCP-Route zu Portainer weg, und zurueck geht es nur noch ueber die Portainer-Oberflaeche oder die API. Den Stack des Reverse Proxys besser in der Portainer-Oberflaeche oder direkt gegen die Portainer-API aendern: Schlaegt das Update dort fehl, ist auch die MCP-Route weg.
- **Secrets nicht als Stack-Variablen.** Stack-Variablen stehen im Klartext in Portainer und in `docker inspect`. Upstream-Bearer deshalb aus einer Datei lesen lassen, siehe [Upstream Bearer aus einer Secrets-Datei](#upstream-bearer-aus-einer-secrets-datei). Master-Key und Bootstrap-Passwort liest der Gateway nur aus der Umgebung; wer sie aus Portainer heraushalten will, setzt sie ueber eine `env_file` mit absolutem Pfad (bleibt in `docker inspect` sichtbar) oder ueber ein Wrapper-Skript als Entrypoint, das die Datei erst beim Start einliest.

Die Befehle im naechsten Abschnitt nennen `docker compose`. Im Stack entspricht `docker compose stop <dienst>` dem Stoppen des Containers in Portainer und `docker compose up -d` dem Stack-Update; `chown` und `chmod` laufen weiter auf dem Host.

### Container-Haertung

Das Image laeuft nicht als root, sondern als fester Nutzer `gateway` mit UID/GID `10001:10001`. Das Compose-Beispiel setzt zusaetzlich `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, ein `tmpfs` auf `/tmp` und ein eigenes Netz `mcp-gateway-edge`, in dem nur Reverse-Proxy und Gateway haengen.

Was der Gateway schreibt:

| Pfad | Inhalt | Modus |
| --- | --- | --- |
| `/config/routes.yaml` | Routen (Dashboard speichert hierhin) | 0644 |
| `/data/auth-store.enc` | verschluesselter Auth-Store | 0600 |
| `/data/openapi/` | hochgeladene OpenAPI-Dokumente | 0750 / 0640 |
| `/data/stdio-mcp/` | installierte STDIO-Binaries | 0750 |
| `/tmp` | Scratch (tmpfs, geht beim Neustart verloren) | - |

Alle Dateien werden ueber eine temporaere Datei im selben Ordner und `rename` geschrieben. Deshalb muss der Nutzer im **Ordner** schreiben duerfen, Schreibrecht nur auf die Datei reicht nicht. Der Rest des Dateisystems darf schreibgeschuetzt sein.

**Umstieg von einem aelteren Image (lief als root):** Bestehende Bind-Mounts gehoeren dann root, `auth-store.enc` hat Modus 0600. Ohne Anpassung startet der neue Container nicht (`failed to read routes config ... permission denied`). Rechte und Image in einem Schritt umstellen:

```sh
docker compose stop mcp-oauth-gateway
sudo chown -R 10001:10001 ./config ./data
sudo chmod 700 ./config ./data
# danach Image-Tag wechseln
docker compose up -d --no-deps mcp-oauth-gateway
```

- `chown` mit numerischer ID braucht kein Nutzerkonto auf dem Host. Alternativ bleiben die Ordner beim bisherigen Besitzer und der Container startet mit `user: "<uid>:<gid>"` dieses Besitzers.
- Rollback auf ein altes Image (root): Mit der alten Compose-Datei ohne `cap_drop` geht das ohne Rueckaendern der Rechte, root liest und schreibt dann auch Dateien von 10001. Bleibt dagegen `cap_drop: [ALL]` aktiv, fehlt root `CAP_DAC_OVERRIDE` und es kommt nicht in Ordner mit Modus 700 und Besitzer 10001. Dann entweder `cap_drop` fuer den Rollback entfernen oder die Ordner zurueckgeben (`sudo chown -R 0:0 ./config ./data`). Dateien, die das alte Image neu anlegt, gehoeren wieder root und muessen vor dem naechsten Umstieg erneut uebergeben werden.
- Bereits installierte STDIO-Binaries unter `/data/stdio-mcp` gehoeren ebenfalls root (0750) und sind ohne das `chown -R` nicht mehr ausfuehrbar.
- STDIO-Kindprozesse erben Nutzer, `HOME=/tmp` und `TMPDIR=/tmp`. `/tmp` ist im Beispiel `noexec`: Werkzeuge, die sich nach `/tmp` entpacken und von dort starten, brauchen `exec` am tmpfs oder ein eigenes Volume.
- Mit Docker-Management braucht der Nutzer die Gruppe des Sockets (`group_add`). Das entspricht weiterhin Root-Rechten auf dem Host.
- Port 8080 liegt ueber 1024, es wird keine Capability gebraucht.

### Festgelegte Actions und Basis-Images

Die Workflows nennen jede Action mit dem vollen Commit-SHA und der Version als Kommentar (`uses: actions/checkout@<40 Hex> # v7.0.1`). Das `Dockerfile` nennt beide Basis-Images mit Digest (`golang:1.27-trixie@sha256:...`, `debian:trixie-slim@sha256:...`). Ein Tag kann jederzeit auf anderen Code zeigen, ein SHA oder Digest nicht. `scripts/check-pins.sh` laeuft im Workflow `Test` und lehnt jeden Eintrag ohne SHA oder Digest ab.

Folge: Updates kommen nicht mehr von selbst, auch keine Sicherheitsupdates von Debian oder Go. Der woechentliche Abhaengigkeits-Check vergleicht deshalb SHA und Digests mit dem aktuellen Stand und meldet Abweichungen. Aktualisieren von Hand:

```sh
# Action: Commit des Tags nachschlagen, SHA und Versionskommentar ersetzen
git ls-remote --tags https://github.com/actions/checkout 'refs/tags/v7*'

# Basis-Image: aktuellen Digest des Tags lesen und im Dockerfile ersetzen
docker buildx imagetools inspect golang:1.27-trixie | grep Digest
docker buildx imagetools inspect debian:trixie-slim | grep Digest
```

Der Digest von `golang` legt auch die Go-Patchversion des Builds fest. Steigt die Version in `go.mod`, muss der Digest im selben Zug mit.

## Managed Deployments

Der Gateway kann HTTP-basierte MCP-Container direkt aus dem Admin-Dashboard erstellen. Diese Docker-Funktion ist standardmaessig deaktiviert, weil der Docker-Socket sehr maechtig ist.

Zum Aktivieren:

- `MCP_GATEWAY_DOCKER_MANAGEMENT_ENABLED=true`
- `MCP_GATEWAY_DOCKER_HOST=unix:///var/run/docker.sock`
- `/var/run/docker.sock:/var/run/docker.sock` als Volume mounten
- `MCP_GATEWAY_DOCKER_NETWORKS` auf ein Docker-Netz setzen, in dem Gateway und neue MCP-Container gemeinsam erreichbar sind

Wichtig:

- Docker-Socket-Zugriff entspricht praktisch Host-Docker-Adminrechten. Aktiviere das nur fuer vertrauenswuerdige Admins.
- Phase 2 verwaltet HTTP-/Streamable-HTTP-MCP-Container aus bestehenden Images.
- Beim Anlegen eines Deployments erstellt der Gateway den Container und speichert automatisch eine Route mit `deployment`-Metadaten in `routes.yaml`.

### Artefakt-Builds

Phase 4 kann aus einem verifizierten Binary-Artefakt ein eigenes Docker-Image bauen. Der Gateway nimmt dabei bewusst keine freien Dockerfiles und keine frei eingegebenen Shell-Kommandos entgegen.

Aktivierung:

- `MCP_GATEWAY_DOCKER_MANAGEMENT_ENABLED=true`
- `MCP_GATEWAY_BUILD_ENABLED=true`
- `/var/run/docker.sock:/var/run/docker.sock` als Volume mounten
- `MCP_GATEWAY_BUILD_ALLOWED_BASE_IMAGES` auf die erlaubten Base Images begrenzen

Sicherheitsregeln:

- Uploads und Downloads brauchen immer eine SHA-256-Checksum.
- Downloads muessen HTTPS nutzen und sind standardmaessig auf GitHub-Release-Hosts beschraenkt.
- Wenn `MCP_GATEWAY_BUILD_ALLOW_ANY_DOWNLOAD_HOST=true` gesetzt wird, blockiert der Gateway weiterhin private, Loopback-, Link-Local- und unspezifizierte Zieladressen.
- Entpackt werden nur `tar.gz` und `zip`; absolute Pfade, Traversal, Symlinks, Hardlinks und Spezialdateien werden abgelehnt.
- Das Dockerfile wird vom Gateway generiert und kopiert nur das verifizierte Artefakt nach `/usr/local/bin/mcp-entrypoint`.
- Optionale Start-Argumente werden als JSON-`ENTRYPOINT` geschrieben. Sie werden nicht durch eine Shell interpretiert.

### Native STDIO Routes

Phase 3 erlaubt native STDIO-MCPs direkt im Gateway-Prozess. Dafuer wird kein `supergateway`, kein `mcpo` und kein weiterer Adapter-Container benoetigt.

Eine STDIO-Route sieht so aus:

```yaml
routes:
  - id: local-portainer
    display_name: Local Portainer STDIO
    transport: stdio
    path_prefix: /local-portainer
    scopes_supported:
      - mcp
    access:
      visibility: private
      mode: admin
    stdio:
      command: /tools/portainer-mcp
      args:
        - -server
        - https://portainer:9443
        - -token
        - REPLACE_WITH_PORTAINER_TOKEN
        - -tools
        - /data/portainer-tools.yaml
      env:
        EXAMPLE_ENV: example
```

Wichtig:

- Der Command-Pfad muss im Gateway-Container existieren. Host-Binaries muessen daher als Volume gemountet werden, z.B. `./tools:/tools:ro`.
- Jeder Client bekommt eine eigene `Mcp-Session-Id`; der Gateway startet dafuer einen eigenen STDIO-Prozess und beendet ihn bei `DELETE` oder beim Routenwechsel.
- Der Gateway bridged JSON-RPC direkt zwischen Streamable HTTP und STDIO. Server-seitige Reverse-Requests wie Sampling werden aktuell bewusst abgelehnt.
- Admins sollten nur vertrauenswuerdige Executables eintragen. Native STDIO-Kommandos laufen mit den Rechten des Gateway-Containers.

### Session-Isolation

Jede MCP-Session ist an die Route und den Agenten gebunden, der sie erzeugt hat (User plus OAuth-Login bzw. persoenlicher Bearer-Token, siehe "Agenten und Refresh-Tokens"). Das gilt fuer alle Transporte, auch fuer HTTP-Upstreams, die alle Gateway-User mit demselben Upstream-Bearer sehen:

- Der Gateway gibt `Mcp-Session-Id` nur signiert als `<upstream-id>.<signatur>` an Clients heraus und reicht dem Upstream die urspruengliche ID weiter.
- Eine Session-ID eines anderen Users oder eines anderen Agenten desselben Users wird mit HTTP 404 beantwortet und erreicht den Upstream nicht. Spezifikationskonforme Clients starten daraufhin eine neue Session.
- Mehrere Prozesse mit demselben Login (z.B. zwei Terminals) bekommen trotzdem je eine eigene Session und koennen parallel arbeiten.
- Nach einem Update auf diese Version sind bestehende Session-IDs einmalig ungueltig (404); Clients initialisieren neu.
- Nicht abgedeckt: Legacy-HTTP+SSE-Upstreams, die die Session-ID in der URL (`?sessionId=`) statt im Header fuehren.

STDIO-Prozesse sind zusaetzlich begrenzt:

- Eine Session ohne Anfragen und ohne offenen SSE-Stream wird nach `MCP_GATEWAY_STDIO_SESSION_IDLE_TIMEOUT` beendet (404 beim naechsten Aufruf, der Client initialisiert neu).
- Pro Agent und Route sind hoechstens `MCP_GATEWAY_STDIO_MAX_SESSIONS_PER_AGENT` Sessions offen. Eine weitere Session ersetzt die am laengsten untaetige des Agenten; sind alle aktiv, antwortet der Gateway mit 429.
- Pro Route sind hoechstens `MCP_GATEWAY_STDIO_MAX_SESSIONS_PER_ROUTE` Sessions offen; danach 503. Sessions anderer Agenten werden dafuer nie beendet.
- Wird ein Nutzer geloescht, ein Geraet oder Bearer-Token widerrufen oder verliert ein Nutzer durch Gruppen- oder Admin-Aenderungen den Zugriff, beendet der Gateway dessen STDIO-Sessions sofort. Zusaetzlich prueft er das regelmaessig (spaetestens jede Minute).
- HTTP-Upstreams verwalten ihre Sessions selbst; der Gateway blockiert dort jede Anfrage ohne gueltigen Zugriff, beendet die Upstream-Session aber nicht aktiv.

### STDIO Installer

Der optionale STDIO-Installer nimmt dir die NAS-Handarbeit ab: Im Deployments-Reiter kannst du ein Binary-Artefakt hochladen, per HTTPS-URL herunterladen oder aus einem GitHub-Release auswaehlen. Der Gateway installiert die ausgewaehlte Executable in einen persistenten Ordner unter `MCP_GATEWAY_STDIO_STORE_DIR`, erstellt eine STDIO-Route und speichert eingegebene Env-Werte im verschluesselten Auth-Store.

Aktivierung:

- `MCP_GATEWAY_STDIO_INSTALL_ENABLED=true`
- `MCP_GATEWAY_STDIO_STORE_DIR=/data/stdio-mcp`
- `MCP_GATEWAY_STDIO_MAX_ARTIFACT_MB=100`
- optional `MCP_GATEWAY_STDIO_ALLOWED_DOWNLOAD_HOSTS` fuer erlaubte Download-Hosts

Sicherheitsregeln:

- HTTPS-URL-Installs brauchen eine SHA-256-Checksum.
- GitHub-Release-Installs nutzen vorhandene GitHub-Asset-Digests, falls verfuegbar; sonst kann eine SHA-256-Checksum angegeben werden.
- Uploads sind lokal moeglich; die berechnete SHA-256 wird im Manifest gespeichert.
- Entpackt werden `tar.gz`, `tar.xz` und `zip`; absolute Pfade, Traversal, Symlinks, Hardlinks und Spezialdateien werden abgelehnt.
- Der Gateway kopiert nur die ausgewaehlte Executable nach `<store>/<route-id>/bin/` und macht sie ausfuehrbar.
- Zusaetzliche Ordner wie `downloads` werden nur erstellt, wenn du sie im Dashboard explizit angibst.
- Env-Werte aus dem Installer landen nicht in `routes.yaml`; dort stehen nur `stdio.env_secret_refs`. Beim Start des STDIO-Prozesses loest der Gateway diese Referenzen aus dem verschluesselten Store auf.

### OpenAPI Routes

Phase 5 kann OpenAPI-3.x-Spezifikationen als MCP-Tools bereitstellen. Jede Operation unter `paths` wird zu einem Tool; `operationId` wird als Tool-Name genutzt, ansonsten erzeugt der Gateway einen stabilen Namen aus HTTP-Methode und Pfad.

Beispiel:

```yaml
routes:
  - id: example-openapi
    display_name: Example OpenAPI Tools
    transport: openapi
    path_prefix: /example-openapi
    scopes_supported:
      - mcp
    openapi:
      spec_path: /data/openapi/example.yaml
      base_url: https://api.example.com
      headers:
        Authorization: "Bearer REPLACE_WITH_INTERNAL_API_TOKEN"
      timeout_seconds: 30
```

Hinweise:

- Unterstuetzt werden OpenAPI-3.x-Dokumente, aktuell getestet gegen die offizielle OpenAPI Specification 3.2.0.
- Der Gateway verarbeitet `path`, `query`, `querystring`, `header` und `cookie` Parameter. OpenAPI-Header-Parameter fuer `Accept`, `Content-Type` und `Authorization` werden gemaess OAS nicht als frei modellierte Parameter uebernommen; interne API-Auth setzt du ueber `openapi.headers`.
- Request Bodies mit `application/json`, JSON-Suffix-Medientypen, `text/plain` und `application/x-www-form-urlencoded` werden unterstuetzt.
- Lokale `$ref`s werden begrenzt aufgeloest; externe `$ref`s werden aus Sicherheitsgruenden nicht automatisch nachgeladen.
- OpenAPI-Routen nutzen weiterhin den Gateway-OAuth-Schutz. Das bedeutet: Clients sehen nur den MCP-Endpunkt des Gateways, nicht direkt deine Ziel-API.
- Offizielle Referenz: [OpenAPI Specification](https://spec.openapis.org/oas/latest.html).

### MCP zu OpenAPI

Jede MCP-Route stellt zusaetzlich eine generierte OpenAPI-3.1-Spezifikation bereit:

- `GET /<route>/openapi.json` listet alle aktuell per `tools/list` gefundenen MCP-Tools als OpenAPI-Operationen.
- `POST /<route>/openapi/tools/<operationId>` ruft das zugehoerige MCP-Tool per `tools/call` auf.
- Tool-Calls sind mit derselben OAuth-/Bearer-Policy wie `/<route>/mcp` geschuetzt.
- Der Adapter haelt pro Route und Agent eine initialisierte MCP-Session offen (bei STDIO-Routen also einen laufenden Prozess) und cached `tools/list` fuer 60 Sekunden. Unbekannte Tools loesen hoechstens alle 5 Sekunden einen Refresh aus. Sessions werden nach 10 Minuten Leerlauf, bei Routen-Aenderungen, ab 16 Sessions pro Nutzer und ab 256 Sessions insgesamt (jeweils die am laengsten unbenutzte) geschlossen. Mit `openapi_session_mode: per_request` (im Dashboard: "OpenAPI-Adapter Sessions") bekommt jeder OpenAPI-Aufruf eine eigene, danach geschlossene Session, z.B. fuer zustandsbehaftete Tools, deren Aufrufe sich nicht beeinflussen sollen. Lehnt der Upstream eine abgelaufene Session ab (HTTP 404/400), baut der Gateway einmalig eine neue Session auf und wiederholt den Aufruf.
- Die Spec gibt es nur mit Anmeldung (Browser-Sitzung oder Bearer-Token) und nur fuer Nutzer, die die Route verwenden duerfen. Das gilt auch fuer Public-Routen: "public" heisst "alle angemeldeten Nutzer". Der Katalog verlinkt die Spec weiterhin. Clients wie Open WebUI brauchen dafuer einen Bearer-Token in der Verbindung.
- Fehlertexte des Upstreams (HTTP-Antworten, Verbindungsfehler) stehen nur im Gateway-Log. Der Client bekommt eine allgemeine Meldung; JSON-RPC-Fehler des MCP-Servers selbst werden weitergegeben.
- Open WebUI haengt beim Verbindungstest teils selbst `/openapi.json` an. Trage dort bevorzugt die Route-Basis ein, z.B. `https://mcp.example.com/legal`; der Gateway akzeptiert zur Kompatibilitaet aber auch `/<route>/openapi.json/openapi.json`.

Unter `/<route>/mcp` leitet der Gateway nur den MCP-Pfad selbst und saubere Unterpfade weiter. Pfade mit `..`, `.`, leeren Segmenten, Backslashes oder kodierten Varianten davon beantwortet er mit `400 invalid_path`, ohne den Upstream zu kontaktieren.

Damit koennen Clients, die MCP noch nicht sauber aufrufen, aber OpenAPI importieren koennen, dieselben Gateway-Routen verwenden.

## Erreichbarkeits-Checks

Der Gateway prueft jede Route mit einem echten MCP-Durchlauf (`initialize` und `tools/list`) ueber denselben Weg wie ein Client, inklusive Upstream-Bearer und Session-Bindung. Die Probe-Session wird danach wieder geschlossen.

- Beim Speichern einer Route und nach einer STDIO-Installation laeuft der Check sofort; ein Fehler erscheint direkt im Dashboard (die Route wird trotzdem gespeichert). Neue Docker-Deployments werden nach 10 Sekunden im Hintergrund geprueft.
- Im Hintergrund laufen alle Checks alle `MCP_GATEWAY_HEALTHCHECK_INTERVAL` (erste Runde ca. 15 Sekunden nach dem Start, hoechstens 4 parallel, 15 Sekunden Timeout pro Route). Abschalten mit `MCP_GATEWAY_HEALTHCHECK_ENABLED=false`.
- Im Admin-Dashboard zeigen die Routen-Uebersicht und der Route-Editor Status, Zeitpunkt, Tool-Anzahl/Latenz bzw. die Fehlerursache. "Jetzt pruefen" und "Alle pruefen" starten Checks manuell.
- Der oeffentliche Katalog (`/`, `/?format=json`, `/<route>`) zeigt nur Status, Zeitpunkt, Latenz und Tool-Anzahl, keine Fehlerdetails, da diese interne Hosts nennen koennen.
- Der Check laeuft ohne Nutzer: Er sendet den globalen Upstream-Bearer und alle `forward_headers` ohne Nutzer-Platzhalter (z.B. einen statischen API-Key), aber keine Header mit `{email}`/`{user_id}`. Haengt die Upstream-Anmeldung nur an nutzerspezifischen Bearern oder solchen Headern, meldet er "Eingeschraenkt pruefbar" statt "Gestoert".
- STDIO-Routen starten fuer jeden Check kurz einen eigenen Prozess.
- Die Ergebnisse liegen nur im Speicher und sind nach einem Neustart bis zur ersten Runde "Noch nicht geprueft".

## Dashboard

Nach dem Login mit dem Bootstrap-Admin erreichst du das Dashboard unter:

- `https://mcp.example.com/admin`

Dort kannst du:

- neue MCP-Routen anlegen
- bestehende Routen bearbeiten oder loeschen
- `forward_headers` pflegen
- Route-IDs leer lassen, damit sie automatisch aus Display Name oder Path Prefix erzeugt werden
- im Deployments-Reiter HTTP-MCP-Container aus Docker-Images oder native STDIO-Routen erstellen
- im Deployments-Reiter STDIO-MCPs per Upload, Download oder GitHub-Release installieren
- im Deployments-Reiter aus verifizierten Artefakten eigene Images bauen
- OpenAPI-Specs hochladen oder per URL referenzieren und als MCP-Route speichern
- Routen als public oder private markieren
- Routen auf alle angemeldeten Nutzer, bestimmte Nutzer/Gruppen oder nur Admins beschraenken
- Gruppen anlegen und Nutzern zuweisen
- interne Upstream-Bearer fuer MCP-Server wie n8n-mcp verschluesselt hinterlegen, global pro Route oder nutzerspezifisch
- Deployment-Metadaten wie `MCP_HTTP_SESSION_MODE` oder interne `AUTH_TOKEN`-Werte fuer Upstreams dokumentieren
- Benutzer anlegen, loeschen und Admin-Rechte vergeben
- `routes.yaml` importieren und exportieren

Wichtig:

- Das Dashboard aendert die Gateway-Routen live und schreibt sie nach `routes.yaml` zurueck.
- Beim Speichern wird nur neu gestartet, was sich wirklich geaendert hat: Aendern sich nur Anzeigename, Beschreibung, Doku-Link, Notizen, Scopes, Zugriffsregeln, OpenAPI-Session-Modus oder Deployment-Metadaten, laufen bestehende Sessions und STDIO-Prozesse weiter. Verliert ein Nutzer durch geaenderte Zugriffsregeln den Zugriff, werden nur seine Sessions beendet. Aenderungen an Transport, Upstream, Pfaden, Headern, STDIO-Kommando, -Argumenten, -Umgebung oder an den Werten der Installer-Secrets starten nur diese Route neu. Andere Routen sind nie betroffen.
- "Neu starten" im Route-Editor beendet alle Sessions der Route und startet sie neu, z.B. nachdem eine Executable unter gleichem Pfad ersetzt wurde.
- Upstream-Umgebungsvariablen werden bei HTTP-Routen als Deployment-Metadaten gespeichert. Bei manuell gepflegten STDIO-Routen werden `stdio.env`-Werte an den gestarteten Prozess uebergeben; vom Installer erfasste Env-Secrets werden verschluesselt gespeichert und per `stdio.env_secret_refs` referenziert.
- Full Export kann interne Tokens in `upstream_environment` oder manuellem `stdio.env` enthalten. Installer-Secrets, Upstream-Bearer und Zugangsdaten in `forward_headers` (siehe Sicherheit) bleiben im verschluesselten Auth-Store und werden nicht als Klartext exportiert.

### Upstream Bearer Auth

Wenn ein MCP-Upstream selbst einen Bearer erwartet, z.B. `ghcr.io/czlonkowski/n8n-mcp` mit `AUTH_TOKEN`, speichere diesen im Dashboard in der Route unter `Erweiterte Einstellungen -> Upstream Bearer Auth`. Der Gateway nutzt weiterhin OAuth fuer externe Clients, ersetzt aber beim Request zum Upstream den Header:

```http
Authorization: Bearer <interner-upstream-token>
```

Beim Speichern entfernt das Dashboard ein vorangestelltes `Bearer ` und umschliessende Anfuehrungszeichen (wie sie beim Kopieren aus einer Compose-Datei entstehen) und weist Werte mit Anfuehrungszeichen oder Leerzeichen im Inneren zurueck.

Lehnt ein Upstream die Zugangsdaten des Gateways mit 401 ab, antwortet der Gateway dem Client mit 502 `upstream_unauthorized` statt die 401 durchzureichen, und loggt `gateway upstream rejected credentials route=...`. Eine durchgereichte 401 wuerde OAuth-Clients wie Claude glauben lassen, ihr eigenes Gateway-Token sei ungueltig, und sie in Endlosschleifen erneuter Anmeldungen schicken. Routen mit `pass_authorization_header: true` reichen die 401 des Upstreams weiterhin durch. Hinweis: Steht Cloudflare vor dem Gateway, ersetzt es den Text jeder 502 durch eine eigene Fehlerseite; die Ursache steht dann im Gateway-Log.

Nutzerspezifische Upstream-Bearer haben Vorrang vor dem globalen Route-Bearer. So kann ein gemeinsamer Gateway-OAuth vor mehreren MCPs liegen, waehrend einzelne Upstreams weiterhin ihre eigenen Secrets behalten.

Bei `ghcr.io/czlonkowski/n8n-mcp` ist der interne Container-Port standardmaessig `3000`, nicht `8080`. Die Route sollte deshalb typischerweise `upstream: http://n8n-mcp:3000` und `upstream_mcp_path: /mcp` nutzen. Der n8n-MCP-Container selbst braucht denselben Wert als `AUTH_TOKEN`, den du im Gateway als Upstream Bearer speicherst.

### Upstream OAuth (Anmeldung je Nutzer am Upstream)

Manche MCP-Server sind selbst per OAuth geschuetzt und kennen keinen festen Bearer, zum Beispiel gehostete Dienste wie der Notion-MCP (`https://mcp.notion.com`). Fuer solche Routen wird der Gateway selbst zum OAuth-Client des Upstreams:

```yaml
routes:
  - id: notion
    display_name: Notion
    path_prefix: /notion
    upstream: https://mcp.notion.com
    upstream_mcp_path: /mcp
    upstream_oauth:
      enabled: true
      # scope: ""        # optional, leer = Vorgabe des Dienstes
      # client_id: ""    # optional, leer = dynamische Registrierung
      # client_secret_key: ""            # optional, macht client_id zum vertraulichen Client
      # token_endpoint_auth_method: ""   # optional, client_secret_basic (Standard) oder client_secret_post
      # external_origin: ""              # optional, siehe "Interner Upstream mit externem Login"
```

Ablauf:

- MCP-Clients melden sich wie bei jeder Route nur am Gateway an. Ein Upstream-Token sehen sie nie.
- Jeder Gateway-Nutzer verbindet einmalig sein eigenes Konto beim Dienst: unter `/account/connections` ("Verbundene Dienste") auf "Verbinden", beim Dienst zustimmen, fertig. Fuegt jemand die Route in einem Client hinzu und ist noch nicht verbunden, haelt der Gateway die Freigabe an, fuehrt erst durch die Anmeldung beim Dienst und danach zurueck zur Freigabe des Clients.
- Der Gateway findet die Endpunkte selbst (Protected Resource Metadata nach RFC 9728, Authorization Server Metadata nach RFC 8414), registriert sich einmalig dynamisch als oeffentlicher Client (RFC 7591) und nutzt Authorization Code mit PKCE (S256) und `resource` (RFC 8707). Redirect-URI ist `<PUBLIC_BASE_URL>/account/connections/callback`.
- Access- und Refresh-Token liegen je Nutzer und Route im verschluesselten Auth-Store, nie in `routes.yaml`, in Exporten, Logs oder im Dashboard. Der Gateway erneuert das Access-Token rechtzeitig vor Ablauf, pro Verbindung immer nur einmal gleichzeitig, und speichert das neue Refresh-Token im selben Schritt.
- Ohne Verbindung beantwortet der Gateway MCP-Anfragen mit `403 upstream_authorization_required` und nennt in `connect_url` die Seite zum Verbinden. Lehnt der Dienst die Erneuerung endgueltig ab (`invalid_grant`, z.B. nach "Trennen" beim Dienst, Passwortwechsel oder Ablauf), loescht der Gateway die Tokens und der Nutzer verbindet neu. Bei einer voruebergehenden Stoerung bleibt die Verbindung erhalten (`502 upstream_token_unavailable`).
- "Trennen" loescht die Tokens im Gateway und widerruft sie, soweit der Dienst das anbietet (RFC 7009), auch dort. Wird ein Nutzer geloescht oder Upstream OAuth fuer die Route abgeschaltet, verschwinden die Tokens ebenfalls.

Hinweise:

- Nur fuer HTTP-Routen. Upstream-Bearer (auch aus der Secrets-Datei) und `pass_authorization_header` gelten fuer solche Routen nicht; die Kombination mit `pass_authorization_header` wird abgelehnt.
- An den Upstream gehen weder `X-Forwarded-*`-Header noch Cookies des Aufrufers.
- Adressen aus den Metadaten des Upstreams muessen HTTPS sein; Klartext-HTTP ist nur auf dem Origin des Upstreams selbst erlaubt (interner Container). Verbindungen zu Loopback-, privaten und Link-Local-Adressen lehnt der Gateway ab, ausser sie gehen an den Host des konfigurierten Upstreams (bei Routen mit `external_origin` enger, siehe unten); geprueft wird beim Verbindungsaufbau, also auch fuer Namen, die auf interne Adressen zeigen. Weiterleitungen folgt der Gateway dabei nicht. Laeuft der Gateway hinter einem Forward-Proxy (`HTTPS_PROXY`), loest der Proxy die Namen auf und diese Pruefung greift nicht.
- Tokens sind an die Upstream-Adresse gebunden, fuer die sie ausgestellt wurden. Zeigt die Route spaeter auf eine andere Adresse, werden sie geloescht statt dorthin gesendet.
- **Scope.** Ohne `scope` schickt der Gateway beim Verbinden keinen Scope mit und ueberlaesst die Wahl dem Dienst. Manche Dienste lehnen das ab und zeigen im Browser eine Meldung wie "needs at least one scope". Dann die gewuenschten Scopes mit Leerzeichen getrennt eintragen, z.B. `scope: "secrets:describe secrets:write"`. Welche es gibt, steht in `scopes_supported` der Protected Resource Metadata bzw. der Authorization Server Metadata des Dienstes. Nur anfordern, was die Clients wirklich brauchen: Der Scope gilt fuer alle Nutzer der Route. Der Wert wirkt nur beim Verbinden: Bestehende Verbindungen behalten ihre bisherigen Rechte, bis der Nutzer trennt und neu verbindet.
- Bietet der Dienst keine dynamische Registrierung, legst du dort von Hand einen Client (mit PKCE) mit der Redirect-URI oben an und traegst dessen ID als `client_id` ein. Ohne `client_secret_key` behandelt der Gateway ihn als oeffentlichen Client ohne Secret.
- **Vertraulicher Client.** Vergibt der Dienst fuer den Client ein Secret, nennt `client_secret_key` den Eintrag in der Routen-Secrets-Datei (`MCP_GATEWAY_ROUTE_SECRETS_FILE`), der es enthaelt, z.B. `SECRETS_MANAGER_OAUTH_CLIENT_SECRET`. Das Secret selbst steht nie in `routes.yaml`, im Dashboard, in Exporten oder im Log. Der Gateway authentifiziert sich damit am Token- und am Revocation-Endpoint, also beim Verbinden, Erneuern und Trennen, per HTTP Basic (`client_secret_basic`) oder mit `token_endpoint_auth_method: client_secret_post` im Formular. `client_secret_key` braucht `client_id`, `token_endpoint_auth_method` braucht `client_secret_key`, und der Key darf nicht zugleich der Bearer-Key einer Route sein (auch nicht der aus der Routen-ID abgeleitete); zwei Routen duerfen sich dagegen einen `client_secret_key` teilen, wenn sie denselben Client desselben Dienstes nutzen. Fehlt der Eintrag in der Datei (oder ist keine Secrets-Datei konfiguriert), verbindet und erneuert der Gateway fuer diese Route nicht; er faellt nie auf einen oeffentlichen Client zurueck. Der Health-Check meldet den fehlenden Key. Lehnt der Dienst das Secret ab (`invalid_client`, z.B. Tippfehler oder Rotation beim Dienst vor der Datei), bleiben die Verbindungen der Nutzer erhalten: Der Gateway loggt den Fehler, antwortet nach Ablauf des Access-Tokens mit `502 upstream_token_unavailable` und erneuert wieder, sobald das richtige Secret in der Datei steht. Bei HTTP Basic kodiert der Gateway Client-ID und Secret nach RFC 6749 (form-urlencoded); kommt ein Dienst mit Sonderzeichen wie `+`, `/` oder `=` im Secret nicht zurecht, hilft `client_secret_post`.
- Die Client-Registrierung haengt an Issuer und Redirect-URI. Aendert sich `MCP_GATEWAY_PUBLIC_BASE_URL`, registriert sich der Gateway neu und alle Nutzer muessen neu verbinden.
- Der Health-Check hat keinen Nutzer und damit kein Token. Er prueft bei diesen Routen nur, ob Upstream und OAuth-Metadaten erreichbar sind, und zeigt deshalb "Eingeschraenkt pruefbar" statt einer Tool-Zahl.
- Verbindungen gelten je Gateway-Nutzer. Teilen sich mehrere Personen ein Gateway-Konto, teilen sie auch dessen Verbindung zum Dienst.

#### Interner Upstream mit externem Login (`external_origin`)

Fuer einen selbst gehosteten Dienst, dessen MCP-Server im Docker-Netz des Gateways liegt (`http://service-backend:8080`), der sich selbst aber unter einer anderen, nur im LAN oder VPN erreichbaren Adresse meldet (`https://service.lan.example:8443` als Issuer, Anmeldeseite und Resource). Ohne weitere Angabe lehnt der Gateway so einen Dienst ab, weil Resource und Endpunkte nicht zum Upstream passen und private Adressen aus Metadaten gesperrt sind.

```yaml
routes:
  - id: secrets-manager
    display_name: Secrets Manager
    path_prefix: /secrets
    upstream: http://service-backend:8080
    upstream_mcp_path: /api/mcp
    access:
      visibility: private
      mode: admin
    upstream_oauth:
      enabled: true
      external_origin: https://service.lan.example:8443
      client_id: <beim Dienst registrierter Client>
      client_secret_key: SECRETS_MANAGER_OAUTH_CLIENT_SECRET
```

Was `external_origin` bewirkt:

- **Browser bleibt extern.** Zum Anmelden schickt der Gateway den Browser unveraendert an den `authorization_endpoint` des Dienstes am externen Ursprung. Verbinden geht deshalb nur aus dem LAN oder VPN des Dienstes; die Kontoseite, `/account/routes` (`connect_lan_only`, `connect_hint`) und die Antwort `upstream_authorization_required` sagen das dazu. Ist die Verbindung einmal hergestellt, funktioniert der MCP-Server von ueberall, auch das Erneuern der Tokens.
- **Eigene Aufrufe gehen an den Upstream.** Alles, was der Gateway selbst am externen Ursprung abrufen muesste (Protected Resource Metadata, Authorization Server Metadata, Token- und Revocation-Endpoint), ruft er stattdessen am `upstream` auf: Schema, Host und Port werden ersetzt, Pfad und Query bleiben. Den externen Ursprung selbst kontaktiert der Gateway nie. Voraussetzung: Der Dienst bedient am internen Port dieselben Pfade wie extern und nennt in seinen Metadaten unabhaengig vom `Host`-Header seine externe Adresse.
- **Nur dieser eine Ursprung.** Issuer, Authorization- und Token-Endpoint muessen exakt am `external_origin` liegen (Schema, Host und Port). Der interne Ursprung, ein anderer Port, `http`, ein dritter Host oder ein oeffentlicher fremder Authorization-Server werden mit einer Fehlermeldung abgelehnt, die das Gateway-Log und der Health-Check zeigen. Ein Revocation- oder Registrierungs-Endpoint an anderer Stelle wird ignoriert. Fuer solche Routen erreicht der Gateway bei OAuth-Aufrufen ausschliesslich den Ursprung des Upstreams, auch keinen anderen Port desselben Hosts, und nutzt dafuer nie einen Forward-Proxy (`HTTPS_PROXY`/`HTTP_PROXY`).
- **Issuer und Resource bleiben extern.** `resource` muss `external_origin` plus MCP-Pfad sein oder ein Pfad-Praefix davon an Segmentgrenzen (RFC 9728) und geht so, wie der Dienst es meldet, in Authorize- und Token-Request (RFC 8707). Der Issuer aus den Metadaten und `iss` in der Antwort des Dienstes werden Zeichen fuer Zeichen verglichen, ohne Normalisierung (RFC 9207). Kuendigt der Dienst `iss` an, ist es Pflicht.
- **Aenderung trennt alle.** Tokens und der Metadaten-Cache sind an den `external_origin` gebunden. Wird er geaendert oder entfernt, verwirft der Gateway beides und alle Nutzer verbinden neu.

Regeln fuer das Feld: nur `https`, nur Schema, Host und Port (kein Pfad, keine Query, keine Nutzerangabe), ungleich dem Ursprung des Upstreams, nur zusammen mit `enabled: true`. `:443` wird weggelassen. Der `upstream` darf dann keinen Basispfad haben. Routen ohne `external_origin` verhalten sich unveraendert.

**Sicherheit: eigenes Docker-Netz.** Das ist eine bewusste Abweichung von RFC 8414 und OAuth 2.1. Die Echtheit des Issuers ergibt sich hier aus der Konfiguration der Route, nicht aus TLS, und Authorization Code, Refresh-Token und Client-Secret laufen unverschluesselt ueber das Docker-Netz zum Dienst. Jeder weitere Container in diesem Netz koennte mitlesen oder sich als Dienst ausgeben. Gateway und Dienst gehoeren deshalb in ein eigenes Netz, in dem sonst nichts haengt; der Gateway kann das nicht pruefen. Ein Beispiel steht auskommentiert in `docker-compose.example.yaml` (`service-oauth`).

Weitere Hinweise:

- Der Client wird beim Dienst von Hand registriert, mit der Redirect-URI `<PUBLIC_BASE_URL>/account/connections/callback`.
- Liegt der externe Ursprung auf einer privaten IP statt auf einem Namen, gehoert diese Adresse in fremden Netzen einem fremden Geraet. Schutz ist dann allein das Zertifikat des Dienstes: Zertifikatswarnungen beim Anmelden nicht wegklicken. Ein Hostname ist robuster.
- Nicht unterstuetzt: ein abweichender `Host`-Header fuer die internen Aufrufe, direkte Aufrufe des externen Ursprungs (auch nicht mit eigener CA) und Client-ID-Metadaten-Dokumente.

### Upstream Bearer aus einer Secrets-Datei

Statt im Admin-Formular kann der globale Upstream-Bearer einer HTTP-Route aus einer Datei kommen, die ein externer Agent pflegt, zum Beispiel der Infisical-Agent. Der Gateway spricht dabei nicht selbst mit dem Secret-Manager: Er liest nur die Datei und laeuft mit dem letzten Stand weiter, wenn der Secret-Manager ausfaellt.

```yaml
environment:
  MCP_GATEWAY_ROUTE_SECRETS_FILE: "/run/gateway-secrets/gateway-routes.env"
volumes:
  # Den Ordner einbinden, nicht die einzelne Datei: Ersetzt der Agent die
  # Datei (neue Inode), saehe der Container bei einem Datei-Mount die alte.
  - ./secrets/gateway:/run/gateway-secrets:ro
```

Format der Datei, eine Zeile je Route:

```
WHATSAPP='wert'
GERMAN_LEGAL_MCP='wert'
```

- Der Schluessel ist die Route-ID in Grossbuchstaben, jedes Zeichen ausser `A-Z` und `0-9` wird zu `_` (`german-legal-mcp` wird `GERMAN_LEGAL_MCP`). Mit `upstream_bearer_key` in der Route (oder im Admin-Formular) laesst sich ein anderer Name festlegen. Zwei Routen mit demselben Schluessel lehnt der Gateway ab.
- Erlaubt sind `KEY='wert'`, `KEY="wert"` und `KEY=wert`, Leerzeilen und `#`-Zeilen. Werte in Anfuehrungszeichen werden woertlich genommen. Ein leerer Wert zaehlt als fehlend.
- Reihenfolge je Anfrage: eigener Bearer des Nutzers, dann die Datei, dann der im Gateway gespeicherte Bearer der Route.
- Die Datei wird alle `MCP_GATEWAY_ROUTE_SECRETS_RELOAD` geprueft (Vergleich ueber den Inhalt). Ein neuer Inhalt gilt, sobald zwei Pruefungen nacheinander denselben Inhalt lesen; so wird keine halb geschriebene Datei uebernommen. Ein neuer Wert wirkt damit nach hoechstens zwei Intervallen, ohne Neustart. `SIGHUP` laedt sofort.
- Ist die Datei nicht lesbar oder fehlerhaft, bleibt der letzte gute Stand. Das Log nennt die Zeilennummer und die Namen der geaenderten Schluessel, nie Werte.
- `MCP_GATEWAY_ROUTE_SECRETS_STRICT=true`: Der im Gateway gespeicherte Bearer der Route wird nicht mehr gesendet. Eine Route, die noch einen gespeicherten Bearer oder ein `upstream_bearer_key` hat, deren Schluessel aber in der Datei fehlt, wird mit `503 upstream_bearer_missing` beantwortet und nicht weitergeleitet. Routen, die nie einen Upstream-Bearer hatten, sind nicht betroffen.
- Das Dashboard zeigt je Route die Quelle (Datei mit Schluesselname, Admin-Formular, fehlt), nie den Wert. Kommt der Wert aus der Datei, ist das Bearer-Feld gesperrt; ein noch gespeicherter Wert laesst sich ueber "Globalen Upstream Bearer loeschen" entfernen.
- Der Gateway schreibt nie in die Datei oder in den Secret-Manager. Ein im Formular eingetragener Bearer landet nur im Auth-Store. Damit das nicht versehentlich passiert, zeigt das Routen-Formular bei aktiver Secrets-Datei, wo der Wert gepflegt wird: den Text aus `MCP_GATEWAY_ROUTE_SECRETS_HINT`, zum Beispiel `Infisical nas-stacks/prod/gateway/routen/{route_id}/UPSTREAM_BEARER`, sonst Schluessel und Dateipfad.
- Mit Token-Broker (`MCP_GATEWAY_SECRET_BROKER_URL`): Ein im Formular eingetragener globaler Upstream-Bearer wird NICHT im Gateway gespeichert, sondern per `POST` (JSON `route_id`, `key`, `value`, `Authorization: Bearer <MCP_GATEWAY_SECRET_BROKER_TOKEN>`) an den Broker uebergeben. Der Broker legt ihn im Secret-Manager ab; das Gateway nutzt ihn, sobald er in der Secrets-Datei steht. Das Gateway ruft den Broker erst auf, nachdem die Route geprueft und gespeichert ist; eine ungueltige Route hinterlaesst also nichts im Secret-Manager. Antwortet der Broker nicht mit `200` und `{"ok":true}`, bleibt die Route gespeichert, der Bearer aber nirgends (auch nicht im Auth-Store), und die Seite meldet das als Fehler. Redirects werden nicht verfolgt. Nutzer-spezifische Bearer bleiben im Auth-Store. Werte mit `${` (Secret-Verweise des Secret-Managers) werden immer abgelehnt, mit und ohne Broker: aufgeloest wuerden sie ein fremdes Secret an den Upstream der Route schicken. Das Gateway bekommt so keinen Lesezugang zum Secret-Manager.
- Rueckweg: `MCP_GATEWAY_ROUTE_SECRETS_FILE` leeren, dann gilt wieder nur der gespeicherte Bearer. Gespeicherte Werte bleiben erhalten, bis sie bewusst geloescht werden.

Nicht aus der Datei gespeist werden bisher `forward_headers`, `openapi.headers` und `stdio.env`.

## Open WebUI Hinweise

Fuer OpenAPI-Tool-Server in Open WebUI ist die URL meistens die Route-Basis, nicht die Spec-Datei:

- OpenAPI Base URL: `https://mcp.example.com/<route>`
- Vom Gateway bereitgestellte Spec: `https://mcp.example.com/<route>/openapi.json`
- OpenAPI Auth fuer geschuetzte Routen: `Bearer` waehlen und im Gateway unter `/account` einen `OpenAPI / Bearer Token` erzeugen. Die Open-WebUI-Option `auth` leitet den OAuth-Token des Open-WebUI-Systembenutzers weiter und ist kein Gateway-Token.

Fuer MCP Streamable HTTP in Open WebUI:

- Type: `MCP (Streamable HTTP)`
- Server URL: `https://mcp.example.com/<route>/mcp`
- Auth: `OAuth 2.1`
- `Register Client` ausfuehren, speichern, danach das Tool im Chat manuell aktivieren und den Browser-Flow abschliessen.

Open WebUI speichert nach `Register Client` die OAuth-Client-Informationen in seiner eigenen Tool-Server-Konfiguration. Wenn du die MCP-URL oder die Gateway-Domain aenderst, reicht es nicht immer, nur das URL-Feld anzupassen. Registriere den Client erneut und speichere die Verbindung danach erneut.

Wenn Open WebUI beim Start des OAuth-Flows auf eine alte Domain wie `https://old.example.com/authorize` umleitet, kommt diese URL in der Regel aus gespeicherten Open-WebUI-`oauth_client_info`, nicht aus dem Gateway. Loesche in Open WebUI die betreffende Tool-Server-Verbindung oder fuehre `Register Client` erneut aus und speichere die Verbindung.

Fuer lokale Tests muss `MCP_GATEWAY_PUBLIC_BASE_URL` exakt zu der URL passen, die Open WebUI nutzt, z.B. `http://gateway.internal:18080`. Die OAuth-Metadata und der `WWW-Authenticate` Header muessen dieselbe Basis-URL ausgeben.

## OAuth Standards

Der Gateway implementiert den OAuth Authorization Code Flow mit PKCE fuer HTTP-basierte MCP-Clients. Die dynamische Client-Registrierung ist offen, damit generische MCP-Clients sich ohne Vorab-Konfiguration registrieren koennen.

Unterstuetzt:

- RFC 6749 Authorization Code und Refresh Token Grants
- RFC 7591 `POST /register` fuer Dynamic Client Registration
- RFC 7592 `GET`, `PUT` und `DELETE /register/{client_id}` mit `registration_access_token`
- `token_endpoint_auth_method`: `none`, `client_secret_post`, `client_secret_basic`
- Kurzlebige, single-use Authorization Codes
- Refresh-Token-Rotation bei jedem Refresh
- Resource-bound Access Tokens fuer MCP-Routen

Bewusst nicht enthalten:

- GitHub OAuth als Login-Provider. Der Gateway nutzt aktuell lokale Nutzerkonten; externe Identity Provider sind fuer eine spaetere Phase vorgesehen.
- Token Introspection, JWT Access Tokens, DPoP, PAR oder mTLS.
- Vollstaendige OpenID-Connect-Identitaetsfunktionen. `/.well-known/openid-configuration` ist nur als Kompatibilitaetsalias fuer Clients vorhanden. Der Pfad soll entfallen, sobald klar ist, dass ihn kein Client braucht. Bis dahin schreibt der Gateway je Client-Kennung (User-Agent) einmal pro Laufzeit eine Logzeile `gateway openid-configuration requested path=... user_agent="..."`, hoechstens 32 verschiedene. Ist die Liste voll, steht das einmal im Log (`further ones are not logged`); ab dann beweist eine fehlende Zeile nichts mehr, bis der Gateway neu startet.

## Oeffentliches Dashboard und Docs

Der Gateway zeigt unter `https://mcp.example.com/` alle Routen, die nicht als private markiert sind. Jede sichtbare Route bekommt ausserdem eine Docs-Seite:

- Gateway-Katalog: `https://mcp.example.com/`
- Gateway-Dokumentation: `https://mcp.example.com/docs`
- Route-Dokumentation: `https://mcp.example.com/<route>/docs`
- Remote MCP URL fuer Clients: `https://mcp.example.com/<route>/mcp`
- OpenAPI Adapter URL: `https://mcp.example.com/<route>/openapi.json`

Private Routen erscheinen nicht im Katalog. Ihre Docs-Seite ist nur fuer angemeldete Nutzer mit passender Berechtigung sichtbar.

### Routenliste fuer angemeldete Clients

`GET /account/routes` liefert als JSON alle Routen, die der Aufrufer nutzen darf, auch solche mit `visibility: private`. Gedacht ist der Endpunkt fuer Dienste, die neue MCP-Server des Gateways selbst uebernehmen sollen, ohne die `routes.yaml` zu lesen.

```bash
curl -H "Authorization: Bearer mgw_..." https://mcp.example.com/account/routes
```

```json
{
  "service": "mcp-oauth-gateway",
  "public_base_url": "https://mcp.example.com",
  "etag": "W/\"3f0c...\"",
  "routes": [
    {
      "id": "n8n",
      "display_name": "n8n MCP",
      "path_prefix": "/n8n",
      "visibility": "private",
      "mcp_url": "https://mcp.example.com/n8n/mcp",
      "openapi_spec_url": "https://mcp.example.com/n8n/openapi.json",
      "route_info_url": "https://mcp.example.com/n8n",
      "protected_resource_metadata_url": "https://mcp.example.com/.well-known/oauth-protected-resource/n8n/mcp",
      "scopes_supported": ["mcp"],
      "health": {"status": "ok", "checked_at": "2026-12-12T18:00:00Z", "latency_ms": 41, "tool_count": 12}
    }
  ]
}
```

- **Anmeldung:** Bearer Token (persoenlicher Token aus dem Account-Portal oder OAuth Access Token) oder die Browser-Sitzung. Ohne gueltige Anmeldung kommt `401` mit `WWW-Authenticate: Bearer`. Einen eigenen OAuth-Ablauf fuer diesen Endpunkt gibt es nicht: der Gateway stellt im Standardbetrieb keine OAuth Tokens fuer sich als Ganzes aus. Dienste nehmen einen persoenlichen Token. Schickt eine Anfrage einen `Authorization`-Header mit, zaehlt nur dieser: ein ungueltiger Token wird abgelehnt, auch wenn daneben ein gueltiges Sitzungs-Cookie liegt.
- **Was in der Liste steht:** jede Route, die die Zugriffsregeln (`mode`, Allow- und Deny-Listen) dem Nutzer erlauben, und fuer die der vorgelegte Token gilt. Ein persoenlicher Token sieht die Routen seiner Routenliste; ein alter Token ohne Routenliste sieht alle erlaubten Routen, solange `MCP_GATEWAY_ALLOW_UNBOUND_PERSONAL_TOKENS=true` ist. Ein OAuth Access Token ist an einen MCP-Server gebunden und sieht nur dessen Route. Mit `MCP_GATEWAY_ALLOW_UNBOUND_TOKENS=true` gilt wie am Proxy: ein OAuth Token ohne Bindung sieht dann alle erlaubten Routen. Wer keine Route nutzen darf, bekommt `200` mit leerer Liste.
- **Was nicht in der Liste steht:** Upstream Bearer, `forward_headers`, Zugriffslisten und Fehlerdetails der Checks. Die Upstream-Adresse (`upstream`) sieht nur die Browser-Sitzung eines Admins, kein Token, auch nicht der eines Admins.
- **`description`** ist das Notizfeld der Route, **`resource_documentation`** der Doku-Link; beide fehlen, wenn sie leer sind.
- **`upstream_oauth`** steht nur bei Routen mit Upstream OAuth: `connected` sagt, ob der Nutzer dort ein Konto verbunden hat; bei Routen mit `external_origin` kommen `connect_lan_only: true` und `connect_hint` dazu (Verbinden nur im LAN/VPN des Dienstes). `connect_url` nennt die Seite dafuer. Ohne Verbindung antwortet die Route mit `403 upstream_authorization_required`.
- **Aenderungen billig erkennen:** Die Antwort traegt einen `ETag` (auch als Feld `etag`). Mit `If-None-Match: <etag>` antwortet der Gateway `304 Not Modified` ohne Body, solange sich die Liste nicht geaendert hat. In den ETag gehen alle Felder ein ausser Zeitpunkt und Latenz des letzten Checks; ein Wechsel von Status oder Tool-Anzahl aendert ihn also. Die Anmeldung wird auch bei `If-None-Match` geprueft. Die Antwort ist mit `Cache-Control: private, no-cache` markiert und gehoert nicht in gemeinsame Caches.

Der oeffentliche Katalog `/?format=json` bleibt unveraendert und listet weiter nur nicht-private Routen, mit oder ohne Anmeldung. Er nennt den neuen Endpunkt im Feld `account_routes_url`.

## Route Access

Jede Route kann eine optionale `access`-Sektion enthalten. Fehlt sie, gilt automatisch:

```yaml
access:
  visibility: public
  mode: public
```

Unterstuetzte Werte:

- `visibility: public` zeigt die Route im oeffentlichen Dashboard.
- `visibility: private` versteckt die Route aus dem Katalog.
- `mode: public` erlaubt allen angemeldeten Nutzern die Nutzung.
- `mode: restricted` erlaubt nur explizit ausgewaehlten Nutzern oder Gruppen die Nutzung.
- `mode: admin` erlaubt nur Admin-Nutzern die Nutzung.
- Explizite Deny-Regeln haben Vorrang vor Allow-Regeln und sperren auch Admin-Nutzer.

## Beispielroute

Siehe [routes.example.yaml](routes.example.yaml).
