# Notimux API production deployment

The production API runs as a Docker Swarm stack on host port `4162`. Host Nginx terminates TLS and
proxies the API, including the `/stream` WebSocket endpoint, to that port. GitHub Actions deploys
only after the API CI workflow succeeds for a push to `main`; every release and image is identified
by the exact 40-character commit SHA.

## Defaults

- Domain: `api.notimux.com`
- API port: `4162`
- Public API base URL: `https://api.notimux.com`

Override the domain or port by setting `API_DOMAIN` or `API_PORT` when running the host scripts.

## One-time VPS bootstrap

Before the first deployment:

1. Point the API domain's `A` record to the VPS and allow ports 80 and 443.
2. Install Docker, initialize a single-node Swarm, and install the Loki Docker logging driver.
3. Install Nginx, Certbot, `curl`, `envsubst`, and the Certbot Nginx support files.
4. Configure all GitHub repository variables and secrets listed below.
5. Copy an `api` release directory to the host, then run:

```bash
cd ~/Notimux/api/COMMIT_SHA/infra
sudo CERTBOT_EMAIL=admin@notimux.com ./scripts/bootstrap-host.sh
```

The existing certificate is reused when present. `CERTBOT_EMAIL` is required only when a new
certificate must be issued.

## GitHub Actions configuration

Repository variables:

- `DOCKERHUB_USERNAME`
- `APP_VERSION` (default `v1`), `LOG_LEVEL` (default `info`), `PORT` (default `4162`)
- `BROWSER_ORIGINS`, `API_BASE_URL`, `FRONTEND_URL`, `AUTH_COOKIE_DOMAIN`
- `POSTGRES_USER`, `POSTGRES_DB`
- `GOOGLE_CLIENT_ID`, `GITHUB_CLIENT_ID`
- `RESEND_FROM`, `PADDLE_SUCCESS_URL`, `PADDLE_PLANS_JSON`
- `LOKI_PORT`, `GRAFANA_PORT`

Repository secrets:

- `DOCKERHUB_TOKEN`, `VPS_HOST`, `VPS_USER`, `VPS_SSH_KEY`
- `DATABASE_URL`, `POSTGRES_PASSWORD`
- `JWT_SECRET`, `EMAIL_CHANGE_SECRET`
- `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_SECRET`
- `SESSION_AUTH_KEY`, `SESSION_ENCRYPTION_KEY`
- `RESEND_API_KEY`, `PADDLE_API_KEY`, `PADDLE_WEBHOOK_SECRET`
- `GRAFANA_PASSWORD`

`DATABASE_URL` must address the Swarm database service (normally host `db`) and match the configured
PostgreSQL database, user, and password. Secrets and the Paddle plan catalog are created as
release-scoped Docker Swarm objects; the current and immediately previous releases are retained.

## Verification

After deployment:

```bash
cd ~/Notimux/api/COMMIT_SHA/infra
./scripts/health-check.sh
```

Both the local and public health endpoints must return HTTP `204`.
