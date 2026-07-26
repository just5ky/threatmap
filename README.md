# threatmap

A public, read-only "threat map" dashboard visualizing real attacks [CrowdSec](https://www.crowdsec.net/) has detected against a self-hosted infrastructure, live at **https://threatmap.justsky.in**.

It queries CrowdSec's own Postgres database directly (source IP, country, ASN, lat/lon, scenario, timestamp) and renders a world map of recent attacks, summary stats, top attack types, top attacker countries, and a recent-activity feed, auto-refreshing every 20 seconds.

## Architecture

```mermaid
flowchart LR
    Internet -->|HTTPS| Pangolin[Pangolin / Traefik]
    Pangolin -->|internal docker network| threatmap[threatmap Go binary]
    threatmap -->|SELECT only, threatmap_reader role| Postgres[(CrowdSec Postgres)]
```

- **Backend**: Go 1.23, `net/http.ServeMux`, no web framework. Two dependencies: `github.com/jackc/pgx/v5` (Postgres driver) and `golang.org/x/time/rate` (per-IP rate limiting).
- **Frontend**: no build step, no framework. Vanilla JS + [Leaflet](https://leafletjs.com/) (vendored locally, not loaded from a CDN).
- **Data source**: CrowdSec's Postgres database, queried through a dedicated least-privilege role.
- **Container**: multi-stage build onto `gcr.io/distroless/static-debian12:nonroot` — no shell, no package manager, non-root, read-only root filesystem, all capabilities dropped.
- **CI/CD**: GitHub Actions builds the image, runs the Python security test suite against an isolated stack, and on success publishes to `ghcr.io/just5ky/threatmap`.

## Security-first design

- **Least-privilege DB access**: a dedicated `threatmap_reader` Postgres role (see `scripts/provision_role.py`) with `SELECT`-only grants on `alerts`/`decisions`, `default_transaction_read_only = on`, a 5s `statement_timeout`, and a connection limit matching the app's pool size. The app never has write access to CrowdSec's database, even in principle.
- **Strict input validation**: `/api/top` and `/api/timeseries` accept `dimension`/`window` only from small fixed allowlists — any other value is rejected with `400` before it ever reaches a query. Every other query parameter is parameterized (`$1`, `$2`, ...); no user input is ever string-concatenated into SQL.
- **Field allowlist**: the API and frontend only ever expose `id`, `createdAt`, `scenario`, `sourceIp`, `sourceCountry`, `sourceAsName`, `lat`, `lon`, `eventsCount`, `kind` — never `message`/`meta`/`events`, which contain internal hostnames and container IPs. Enforced both at the SQL `SELECT` column list and by a pytest allowlist test, so a future accidental `SELECT *` fails CI before an image is ever published.
- **Hardened HTTP headers**: a strict CSP (`script-src 'self'`, no `'unsafe-inline'`, no third-party script origins), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, and a locked-down `Permissions-Policy` on every response.
- **No third-party runtime script dependencies**: Leaflet is vendored into `public/vendor/leaflet/` at a pinned version (checksummed in `SOURCE.txt`) instead of loaded from a CDN `<script src>`, so the CSP can be `script-src 'self'` with zero supply-chain trust exceptions. Map tile *images* still come from CartoDB's CDN (an `img-src` exception, not a script-trust one).
- **Per-IP rate limiting**: token-bucket limiter (`golang.org/x/time/rate`), 5 req/s sustained with a burst of 20, keyed per client IP; over-budget requests get `429`.
- **Non-root, read-only, no-shell container**: distroless runtime image, `USER nonroot:nonroot`, deployed with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
- **Safe error handling**: DB/scan errors are logged server-side and returned to the client as a generic `500 {"error":"internal error"}` — never the raw Postgres error text.
- **Python security regression suite gates every image publish**: see `tests/test_security.py` — SQL-injection probes, the field allowlist, response header checks, and the rate limiter are all exercised against the real container before any image reaches `ghcr.io`.

## Running the security test suite locally

The suite runs against an isolated, ephemeral Postgres + the real `threatmap` image — never against production.

```bash
docker compose -f tests/docker-compose.test.yml up -d --build --wait
pip install -r tests/requirements.txt
THREATMAP_BASE_URL=http://localhost:8090 pytest tests/ -v
docker compose -f tests/docker-compose.test.yml down -v
```

## CI/CD pipeline

`.github/workflows/build.yml` runs on every push to `main`:

1. **`test`** — spins up the isolated stack above and runs the pytest suite.
2. **`docker`** (gated on `test` passing) — builds the image from `Dockerfile` with GitHub Actions layer caching (`type=gha`) and pushes it to `ghcr.io/just5ky/threatmap`, tagged `latest` and `sha-<short-sha>`.

## Local development

```bash
go mod tidy
DATABASE_URL=postgres://threatmap_reader:<password>@localhost:5432/crowdsec go run .
```

## Deployment

The VPS pulls the published image directly — no source is copied to production:

```bash
docker compose pull threatmap && docker compose up -d threatmap
```

Public routing is handled by [Pangolin](https://github.com/fosrl/pangolin) / Traefik, terminating TLS with a wildcard Let's Encrypt certificate for `*.justsky.in`.
