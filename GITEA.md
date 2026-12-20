# Gitea – verbindliche Hinweise für dieses Repo

Stand 20.12.2026. Gilt für Menschen und KI-Agenten (Claude, Claude Code, Codex, ChatGPT). Geht älteren Angaben in README, CLAUDE.md oder AGENTS.md vor (z. B. „GitHub ist Hauptquelle“, „ghcr.io“).

## Auf einen Blick

| Thema | Stand |
|---|---|
| Hauptquelle | Gitea `https://git.scholz-cloud.de/Scholz/mcp-oauth-gateway` (öffentlich, Org `Scholz`) |
| Git-Adresse | `gitea:Scholz/mcp-oauth-gateway.git` (SSH-Alias `gitea`) |
| GitHub | `github.com/PiefkePaul/mcp-oauth-gateway` (öffentlich) ist eine automatische Kopie (git-sync, beide Richtungen) |
| Standard-Branch | `main`, geschützt: nur per PR, kein Force-Push |
| Issues, PRs, Releases, Pakete | in Gitea |
| CI | Gitea Actions, Workflows bleiben in `.github/workflows/` |
| Runner | ohne Docker `ubuntu-latest`; Docker/Image-Jobs `[self-hosted, nas, mcp-oauth-gateway]` |
| Images | Gitea-Registry, Pull `git.scholz-cloud.de/scholz/<image>` |

## Git und Zugang
- `origin` zeigt auf Gitea: `git remote set-url origin gitea:Scholz/mcp-oauth-gateway.git`. Die GitHub-Adresse darf als Remote `github` bleiben, gepusht wird dorthin von Geräten aus nicht.
- Zugangstoken kommen vom Token-Broker nach `~/.config/gitea/gitea.env`. Nie Tokens ins Repo schreiben.
- Gitea hat keine offene Registrierung. Beiträge von außen kommen über GitHub. PRs aus fremden Forks übernimmt git-sync nicht automatisch, Paul übernimmt sie von Hand.
- KI-Agenten nutzen für Gitea den MCP-Connector `Gitea-mcp` oder die Gitea-API, nicht `gh`.

## Zusammenspiel mit GitHub (git-sync)
- git-sync vergleicht Branches und Tags alle 60 s und überträgt nur die geänderte Seite (Dauer 1–2 Minuten).
- Geräte pushen nach Gitea. Cloud-Sessions (sehen nur GitHub) dürfen Branches nach GitHub pushen und dort PRs öffnen; der PR wird in Gitea automatisch angelegt. Gemergt wird in Gitea.
- Auf GitHub keine Issues und keine Releases anlegen.
- Konflikt (beide Seiten haben denselben Branch verschieden geändert): git-sync überschreibt nichts, legt `sync-konflikt/github/<branch>` und ein Gitea-Issue „Sync-Konflikt: …“ an. Nicht selbst per Force-Push auflösen, Paul Bescheid geben. Abgelehnte Pushes erscheinen als Issue „Sync-Fehler: …“.
- Tags werden nur angelegt, nie verschoben oder gelöscht.

## Merge und Deploy
- Änderungen immer auf einem Branch mit PR in Gitea. Gemergt wird von Paul oder mit seinem ausdrücklichen Go.
- Merges deployen nie automatisch. Deploy per Hand auf eine feste `sha-…`-Version, Rollback = vorige `sha-…`.
- Die Instanz auf der NAS ist seit dem 24.11.2026 ein Portainer-Stack (Stack `mcp`, Issue #27). Deploy = Image vorab auf der NAS ziehen, im Stack-Editor den `sha-…`-Tag ändern, „Update the stack“ **ohne** „Re-pull image“ (der Stack enthält lokal gebaute Images, ein Re-pull bricht ab). Kein `docker compose up` mehr im alten Projektordner.
- Das Update kann alle Container des Stacks neu erstellen, also auch die MCP-Server (am 10.12.2026 im Stack-Editor so geschehen). Bei den Updates vom 16.12.2026 über die API wurde nur der Gateway neu erstellt. Nur nach Pauls Go für genau diesen Tag-Wechsel.
- Der Portainer-MCP läuft hinter diesem Gateway und dem Reverse Proxy. Den Stack `mcp` darf ein Agent seit dem 16.12.2026 trotzdem über diesen MCP ändern (Pauls Vorgabe), unter diesen Bedingungen:
  - Pauls Go für genau diese Änderung liegt vor, das Image ist vorab auf der NAS gezogen, `routes.yaml` und `auth-store.enc` sind gesichert.
  - Der Rückweg ist geklärt, bevor der Aufruf rausgeht: Rollback-Tag notiert und Paul erreichbar. Kommt der Gateway nach dem Update nicht hoch, sind die Portainer-Route und der Gitea-Connector weg. Zurückstellen kann dann nur Paul in der Portainer-Oberfläche.
  - Aufruf `updateLocalStack` mit der **ganzen** Stack-Datei, direkt vorher frisch geholt und nur an der gewollten Stelle geändert, `pullImage: false`, `prune: false`. Hat der Stack Variablen, gehen sie unverändert mit (derzeit hat er keine).
  - Der Aufruf kann abreißen, weil der Gateway dabei neu erstellt wird. Bisher kam die Antwort jedes Mal an. Bleibt sie aus: nicht blind wiederholen, sondern zuerst Version der Stack-Datei und laufenden Tag prüfen.
  - Danach wie immer prüfen: `/healthz`, Startzeile im Log, 401 mit `resource_metadata` auf den Routen.
- Den Stack `proxy` weiterhin nie über diesen MCP ändern. Dafür gibt es keine Erfahrung, und ein Fehler dort nimmt zusätzlich alle anderen Dienste hinter dem Proxy mit.
- Allgemeine Hinweise zum Betrieb als Stack: `README.md`, Abschnitt „Betrieb als Portainer-Stack“. Interne Details: NAS-Wiki `infrastruktur/portainer` und `services/mcp-oauth-gateway/konfiguration`.

## CI (Gitea Actions)
- Jobs ohne Docker: `runs-on: ubuntu-latest` (Gitea-Runner `gitea-nas-1`, bewusst ohne Docker-Zugang).
- Docker- und Image-Jobs: `runs-on: [self-hosted, nas, mcp-oauth-gateway]` auf einem CI-Manager-Platz. Der CI-Manager trägt das Repo automatisch ein, sobald ein Job das Label verlangt.
- Öffentliche Repos bekommen CI-Manager-Plätze nur für vertrauenswürdige Läufe: Push auf den Hauptbranch oder einen Tag, PRs aus Branches dieses Repos, `workflow_dispatch`, `schedule`, `release`, jeweils von PiefkePaul ausgelöst. Fork-PRs und Läufe Fremder warten dauerhaft.
- Auf GitHub laufen Jobs nur bei Push nach `main`. Nur-GitHub-Jobs: `if: github.server_url == 'https://github.com' && github.ref == 'refs/heads/main'`. Nur-Gitea-Jobs: `if: github.server_url != 'https://github.com'`.
- `actions/upload-artifact@v4`/`download-artifact@v4` gehen in Gitea nicht, dort `@v3` nehmen. Kein Actions-Cache `type=gha`.

## Container-Images
- Push nur im LAN an `gitea:3000/scholz/<image>` (über die öffentliche Adresse scheitern Uploads über 100 MB). Builder mit `driver-opts: network=host` und `buildkitd-config-inline` (`http = true`, `insecure = true` für `gitea:3000`).
- Pull: `git.scholz-cloud.de/scholz/<image>:sha-<kurz>`.
- Login: Benutzer `piefkepaul`, Passwort `secrets.REGISTRY_TOKEN` (Org-Secret). Es gibt kein `GITEA_REGISTRY_TOKEN`: Gitea verbietet Secret-Namen mit `GITEA_`/`GITHUB_`.
- Tags nur vom Standard-Branch: `latest` und `sha-<7 Zeichen>`. PRs und andere Branches bauen nur.
- Nicht nach `ghcr.io` pushen. Docker Hub ist als Zweitkopie erlaubt (`DOCKERHUB_*`).
- Vorlage: NAS-Wiki `infrastruktur/github-gitea-umzug/vorlage-docker-workflow`.

## Secrets und Variablen
- Org-Secrets `Scholz`: `REGISTRY_TOKEN`, `DOCKERHUB_TOKEN`, `DOCKERHUB_USERNAME`, `DOCKER_USERNAME`, `DOCKER_PASSWORD`.
- Fehlende Werte nie erfinden: Fundort im NAS-Wiki `infrastruktur/schluessel-inventar`, dann Paul fragen.

## Stand in diesem Repo
- Workflows `docker-publish.yml`, `test.yml`, `vulncheck.yml`.
- `docker-publish.yml` ist umgestellt (PR #15, gemergt am 17.11.2026): Der Job `build` läuft nur in Gitea auf `[self-hosted, nas, mcp-oauth-gateway]` und pusht von `main` nach `gitea:3000/scholz/mcp-oauth-gateway` (`latest` und `sha-<7 Zeichen>`). Er hat keinen `pull_request`-Trigger; vor einem Merge lässt sich der Build per `workflow_dispatch` auf dem Branch prüfen (baut nur, pusht nicht). Der Job `dockerhub` läuft nur auf GitHub bei Push nach `main`.
- Pull: `git.scholz-cloud.de/scholz/mcp-oauth-gateway:sha-<kurz>`.

## Quellen (NAS-Wiki, intern)
- `infrastruktur/github-gitea-umzug/plan`, `.../ci-umstellung`, `.../vorlage-docker-workflow`
- `services/git-sync/status`
- `infrastruktur/portainer`, `services/mcp-oauth-gateway/konfiguration`
- `infrastruktur/schluessel-inventar`
