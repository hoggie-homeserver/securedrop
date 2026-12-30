# SecureDrop

A small self-hosted secret-sharing service for humans and AI agents.

Create one-time or limited-view secrets with configurable expiry, optional password protection, and optional title/message. Secrets are encrypted at rest with Fernet and are never written to logs.

## Features

- One-time or limited-view secret links (1–1000 views, or unlimited until expiry)
- Configurable expiry in minutes, hours, or days
- Optional password protection
- Browser UI plus a simple API for agents
- Plain-text (`Accept: text/plain`) and JSON responses
- Encrypted SQLite storage at rest
- No external CSS/JS dependencies
- Small Docker image served by Gunicorn

## Easy Docker install

One line — clone, build, and start:

```bash
git clone https://github.com/hoggie-homeserver/securedrop.git && cd securedrop && docker compose up -d --build
```

Open <http://localhost:8112/>. API docs are at <http://localhost:8112/docs>.

## Prebuilt image (GHCR)

GitHub Actions publishes the image to `ghcr.io/hoggie-homeserver/securedrop:latest`. Once the first build has finished, you can run it without cloning:

```bash
docker run -d --name securedrop --restart unless-stopped -p 8112:8000 -v securedrop_data:/app/data ghcr.io/hoggie-homeserver/securedrop:latest
```

Update later:

```bash
docker pull ghcr.io/hoggie-homeserver/securedrop:latest && docker rm -f securedrop && docker run -d --name securedrop --restart unless-stopped -p 8112:8000 -v securedrop_data:/app/data ghcr.io/hoggie-homeserver/securedrop:latest
```

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATA_DIR` | `/app/data` | Directory for SQLite DB and encryption key |
| `PUBLIC_BASE_URL` | request host | Public URL used when generating links and examples |
| `APP_NAME` | `SecureDrop` | App name shown in the footer |
| `APP_TAGLINE` | `Share secrets safely with people and agents` | Brand tagline |

See `.env.example` for Compose options.

## API

Create a drop:

```bash
curl -s -X POST http://localhost:8112/api/drops \
  -H "Content-Type: application/json" \
  -d '{
    "secret": "my-api-key",
    "title": "Deploy key",
    "ttl_value": 1,
    "ttl_unit": "hours",
    "max_views": 1,
    "password": "optional-password"
  }'
```

Read a drop (consumes a view):

```bash
# JSON response
curl -s http://localhost:8112/api/drops/<id>

# Plain text (best for agents)
curl -s -H "Accept: text/plain" http://localhost:8112/api/drops/<id>

# Password-protected drop
curl -s -H "Accept: text/plain" \
  -H "X-Drop-Password: your-password" \
  http://localhost:8112/api/drops/<id>
```

Check metadata without consuming a view:

```bash
curl -s http://localhost:8112/api/drops/<id>/meta
```

Endpoints:

- `POST /api/drops` — create a drop
- `GET /api/drops/<id>` — read/consume a drop
- `GET /api/drops/<id>/meta` — metadata only
- `GET /api/health` — health check
- `GET /d/<id>` — browser page for the secret
- `GET /docs` — built-in API docs

Status codes: `200` secret returned, `401` password required/incorrect, `404` not found, `410` expired or no views left.

## Data

The data directory contains `securedrop.db` and `secret.key`. Back up the whole directory/volume, and keep `secret.key` private. Without the key, stored secrets cannot be decrypted.
