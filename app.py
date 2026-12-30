import os
import sqlite3
import secrets
import json
from datetime import datetime, timedelta, timezone

from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

app = Flask(__name__)

APP_NAME = os.environ.get('APP_NAME', 'SecureDrop').strip() or 'SecureDrop'
APP_TAGLINE = os.environ.get('APP_TAGLINE', 'Share secrets safely with people and agents').strip() or 'Share secrets safely with people and agents'

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
DB_PATH = os.path.join(DATA_DIR, "securedrop.db")
KEY_PATH = os.path.join(DATA_DIR, "secret.key")


def now_utc():
    return datetime.now(timezone.utc)


def ensure_dirs():
    os.makedirs(DATA_DIR, exist_ok=True)


def get_fernet():
    ensure_dirs()
    if not os.path.exists(KEY_PATH):
        key = Fernet.generate_key()
        with open(KEY_PATH, "wb") as f:
            f.write(key)
        try:
            os.chmod(KEY_PATH, 0o600)
        except Exception:
            pass
    else:
        with open(KEY_PATH, "rb") as f:
            key = f.read().strip()
    return Fernet(key)


FERNET = None


def fernet():
    global FERNET
    if FERNET is None:
        FERNET = get_fernet()
    return FERNET


def db():
    ensure_dirs()
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db():
    conn = db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS drops (
            id TEXT PRIMARY KEY,
            secret_encrypted BLOB NOT NULL,
            title TEXT,
            password_hash TEXT,
            max_views INTEGER NOT NULL DEFAULT 1,
            views_used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            last_viewed_at TEXT
        )
        """
    )
    conn.close()


def parse_dt(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def dt_iso(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def get_drop(conn, drop_id):
    row = conn.execute("SELECT * FROM drops WHERE id = ?", (drop_id,)).fetchone()
    return dict(row) if row else None


def is_expired(drop):
    if not drop.get("expires_at"):
        return False
    return now_utc() >= parse_dt(drop["expires_at"])


def remaining_views(drop):
    max_views = int(drop["max_views"])
    if max_views <= 0:
        return None
    return max(0, max_views - int(drop["views_used"]))


def drop_status(drop):
    if drop is None:
        return "not_found"
    if is_expired(drop):
        return "expired"
    rem = remaining_views(drop)
    if rem is not None and rem <= 0:
        return "consumed"
    return "active"


def encrypt_secret(secret):
    return fernet().encrypt(secret.encode("utf-8"))


def decrypt_secret(blob):
    return fernet().decrypt(blob).decode("utf-8")


def sanitize_title(title):
    title = (title or "").strip()
    return title[:80] if title else None


def parse_ttl_minutes(data):
    if data.get("ttl_minutes") not in (None, ""):
        minutes = int(data["ttl_minutes"])
    else:
        value = data.get("ttl_value")
        unit = (data.get("ttl_unit") or "minutes").lower()
        if value in (None, ""):
            return 60
        value = int(value)
        if unit in ("minute", "minutes", "min", "m"):
            minutes = value
        elif unit in ("hour", "hours", "hr", "h"):
            minutes = value * 60
        elif unit in ("day", "days", "d"):
            minutes = value * 60 * 24
        else:
            minutes = value
    if minutes < 1:
        minutes = 1
    if minutes > 60 * 24 * 30:
        minutes = 60 * 24 * 30
    return minutes


def parse_max_views(data):
    raw = data.get("max_views", 1)
    if isinstance(raw, str) and raw.lower() in ("unlimited", "0", "infinite"):
        return 0
    views = int(raw)
    if views < 0:
        views = 0
    if views > 1000:
        views = 1000
    return views


def esc(s):
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def page(title, body):
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark light" />
  <link rel="icon" type="image/svg+xml" href="/static/favicon.svg" />
  <title>{esc(title)}</title>
  <style>
    :root {{
      --bg: #111318;
      --surface: #181c22;
      --surface2: #1f252d;
      --text: #f5f7fa;
      --muted: #a6b0bf;
      --accent: #7dd3fc;
      --border: #2b3441;
      --danger: #ef4444;
      --ok: #22c55e;
      --radius: 14px;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{ margin: 0; padding: 0; }}
    body {{
      min-height: 100vh;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.5;
      padding: 24px 16px 40px;
    }}
    a {{ color: var(--accent); }}
    .wrap {{ max-width: 1040px; margin: 0 auto; }}
    .topbar {{ display:flex; align-items:flex-start; justify-content:space-between; gap:16px; margin-bottom: 24px; }}
    .brand {{ text-decoration:none; color:inherit; }}
    .brand-name {{ font-size: 1.5rem; font-weight: 750; letter-spacing: -0.02em; }}
    .brand-name span {{ color: var(--accent); }}
    .brand-sub {{ color: var(--muted); font-size: 0.95rem; margin-top: 4px; }}
    .nav {{ display:flex; gap:14px; flex-wrap:wrap; align-items:center; }}
    .nav a {{ color: var(--muted); text-decoration:none; font-size:0.95rem; }}
    .nav a:hover {{ color: var(--text); }}
    .grid {{ display:grid; grid-template-columns: minmax(0, 1.2fr) minmax(0, 0.8fr); gap: 20px; }}
    @media (max-width: 900px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 24px;
    }}
    h1 {{ margin: 0 0 10px; font-size: clamp(1.8rem, 4vw, 2.8rem); line-height: 1.15; letter-spacing: -0.02em; }}
    h2 {{ margin: 0 0 12px; font-size: 1.15rem; }}
    p {{ margin: 0 0 12px; }}
    .muted {{ color: var(--muted); }}
    .stack {{ display:flex; flex-direction:column; gap:16px; }}
    label {{ display:block; font-size: 0.9rem; color: var(--muted); margin-bottom: 6px; }}
    input[type="text"], input[type="number"], input[type="password"], input[type="url"], select, textarea {{
      width: 100%;
      padding: 12px 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--text);
      font: inherit;
      line-height: 1.4;
    }}
    textarea {{ min-height: 180px; resize: vertical; }}
    input::placeholder, textarea::placeholder {{ color: color-mix(in srgb, var(--muted) 80%, transparent); }}
    input:focus, select:focus, textarea:focus {{
      outline: 2px solid color-mix(in srgb, var(--accent) 55%, transparent);
      outline-offset: 1px;
      border-color: color-mix(in srgb, var(--accent) 50%, var(--border));
    }}
    .row {{ display:grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
    @media (max-width: 640px) {{ .row {{ grid-template-columns: 1fr; }} }}
    .btn {{
      appearance: none;
      border: 1px solid transparent;
      background: var(--accent);
      color: #081016;
      padding: 11px 16px;
      border-radius: 10px;
      font: inherit;
      font-weight: 700;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
    }}
    .btn:hover {{ filter: brightness(1.06); }}
    .btn.secondary {{
      background: transparent;
      color: var(--text);
      border-color: var(--border);
    }}
    .btn.secondary:hover {{ background: var(--surface2); filter: none; }}
    .actions {{ display:flex; gap:10px; flex-wrap:wrap; margin-top: 18px; }}
    .meta {{ display:flex; gap:8px; flex-wrap:wrap; margin: 12px 0 0; }}
    .pill {{
      display:inline-flex; align-items:center;
      padding: 5px 10px; border-radius: 999px;
      background: var(--surface2); border: 1px solid var(--border);
      color: var(--muted); font-size: 0.82rem;
    }}
    .notice {{
      padding: 14px 16px; border-radius: 10px;
      background: var(--surface2); border: 1px solid var(--border);
      margin: 14px 0;
    }}
    .notice.error {{ border-color: color-mix(in srgb, var(--danger) 40%, var(--border)); }}
    .notice.ok {{ border-color: color-mix(in srgb, var(--ok) 35%, var(--border)); }}
    .field {{ margin-bottom: 14px; }}
    .help {{ margin-top: 6px; font-size: 0.85rem; color: var(--muted); }}
    .code-block {{
      margin: 10px 0 0;
      background: #0a0d11;
      color: #e7edf5;
      border: 1px solid #2a313c;
      border-radius: 10px;
      overflow: auto;
      -webkit-overflow-scrolling: touch;
    }}
    .code-block pre {{
      margin: 0;
      padding: 14px 16px;
      overflow: visible;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
      font-size: 0.88rem;
      line-height: 1.65;
      white-space: pre;
      min-width: max-content;
    }}
    .code-block code {{
      font: inherit;
      color: inherit;
      background: transparent;
    }}
    .code-block ::selection, .code-block::selection {{
      background: #3b82f6;
      color: #ffffff;
    }}
    .inline-code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.88em;
      background: var(--surface2);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 6px;
    }}
    .secret-box {{
      margin-top: 12px;
      padding: 16px;
      background: var(--surface2);
      border: 1px solid var(--border);
      border-radius: 10px;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.95rem;
      line-height: 1.65;
      user-select: text;
    }}
    .secret-box::selection, .secret-box *::selection {{
      background: color-mix(in srgb, var(--accent) 35%, #3b82f6);
      color: #ffffff;
    }}
    .copy-row {{ display:flex; gap:10px; align-items:stretch; margin-top: 8px; }}
    .copy-row input {{ flex:1; min-width: 0; }}
    .copy-row .btn {{ white-space: nowrap; }}
    @media (max-width: 640px) {{ .copy-row {{ flex-direction: column; }} }}
    .divider {{ height:1px; background: var(--border); margin: 18px 0; }}
    .list {{ margin: 0; padding-left: 18px; color: var(--muted); }}
    .list li {{ margin: 8px 0; }}
    .footer {{ margin-top: 22px; color: var(--muted); font-size: 0.88rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <a class="brand" href="/">
        <div class="brand-name">Secure<span>Drop</span></div>
        <div class="brand-sub">{esc(APP_TAGLINE)}</div>
      </a>
      <nav class="nav">
        <a href="/">Create</a>
        <a href="/docs">API docs</a>
      </nav>
    </div>
    {body}
    <div class="footer">{esc(APP_NAME)} · Encrypted at rest. No secret contents in logs. <a href="/docs">API docs</a></div>
  </div>
</body>
</html>"""
def meta_for_drop(drop):
    rem = remaining_views(drop)
    return {
        "id": drop["id"],
        "title": drop.get("title"),
        "created_at": drop.get("created_at"),
        "expires_at": drop.get("expires_at"),
        "max_views": int(drop["max_views"]),
        "views_used": int(drop["views_used"]),
        "views_remaining": rem,
        "unlimited_views": rem is None,
        "password_required": bool(drop.get("password_hash")),
        "status": drop_status(drop),
    }


def extract_password():
    pw = request.headers.get("X-Drop-Password")
    if pw:
        return pw
    pw = request.args.get("password")
    if pw:
        return pw
    if request.form.get("password"):
        return request.form.get("password")
    data = request.get_json(silent=True) or {}
    if isinstance(data, dict) and data.get("password"):
        return data.get("password")
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def consume_drop(drop_id, password_candidate=None):
    conn = db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        drop = get_drop(conn, drop_id)
        if not drop:
            conn.execute("ROLLBACK")
            return {"ok": False, "status": "not_found"}
        status = drop_status(drop)
        if status in ("expired", "consumed"):
            conn.execute("ROLLBACK")
            return {"ok": False, "status": status, "drop": drop}
        if drop.get("password_hash"):
            if not password_candidate or not check_password_hash(drop["password_hash"], password_candidate):
                conn.execute("ROLLBACK")
                return {"ok": False, "status": "password_required" if not password_candidate else "invalid_password", "drop": drop}
        new_views = int(drop["views_used"]) + 1
        conn.execute(
            "UPDATE drops SET views_used = ?, last_viewed_at = ? WHERE id = ?",
            (new_views, dt_iso(now_utc()), drop_id),
        )
        conn.execute("COMMIT")
        drop["views_used"] = new_views
        drop["last_viewed_at"] = dt_iso(now_utc())
        secret = decrypt_secret(drop["secret_encrypted"])
        return {"ok": True, "status": "ok", "drop": drop, "secret": secret}
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()


def build_drop_from_request(source):
    secret = (source.get("secret") or "").strip()
    if not secret:
        return None, ("secret is required", 400)
    title = sanitize_title(source.get("title"))
    password = (source.get("password") or "").strip() or None
    try:
        ttl_minutes = parse_ttl_minutes(source)
        max_views = parse_max_views(source)
    except Exception:
        return None, ("invalid ttl or max_views", 400)
    drop_id = secrets.token_urlsafe(18)
    created = now_utc()
    expires = created + timedelta(minutes=ttl_minutes)
    conn = db()
    conn.execute(
        """INSERT INTO drops (id, secret_encrypted, title, password_hash, max_views, views_used, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, 0, ?, ?)""",
        (drop_id, encrypt_secret(secret), title,
         generate_password_hash(password) if password else None, max_views, dt_iso(created), dt_iso(expires)),
    )
    conn.close()
    return {
        "id": drop_id,
        "title": title,
        "expires_at": dt_iso(expires),
        "max_views": max_views,
        "password_required": bool(password),
    }, None


def base_url():
    configured = os.environ.get("PUBLIC_BASE_URL")
    if configured:
        return configured.rstrip("/")
    return request.host_url.rstrip("/")


def human_url(drop_id):
    return f"{base_url()}/d/{drop_id}"


def api_url(drop_id):
    return f"{base_url()}/api/drops/{drop_id}"


def meta_url(drop_id):
    return f"{base_url()}/api/drops/{drop_id}/meta"


@app.get("/")
def index():
    body = f"""
    <div class="grid">
      <section class="card">
        <h1>Share a secret safely.</h1>
        <p class="muted">Create a one-time or limited-view secret link. Humans can open it in the browser. AI agents can fetch it through a clean API.</p>

        <form method="post" action="/create" class="stack" style="gap:0;">
          <div class="field">
            <label for="title">Title (optional)</label>
            <input id="title" name="title" type="text" maxlength="80" placeholder="e.g. Production API key for deploy agent" />
          </div>

          <div class="field">
            <label for="secret">Secret</label>
            <textarea id="secret" name="secret" required placeholder="Paste the secret, token, password, or message here..."></textarea>
          </div>

          <div class="row">
            <div class="field">
              <label for="ttl_value">Expires after</label>
              <div class="row">
                <input id="ttl_value" name="ttl_value" type="number" min="1" max="43200" value="1" required />
                <select id="ttl_unit" name="ttl_unit">
                  <option value="minutes">Minutes</option>
                  <option value="hours" selected>Hours</option>
                  <option value="days">Days</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label for="max_views">Max views</label>
              <select id="max_views" name="max_views">
                <option value="1" selected>1 view (burn after read)</option>
                <option value="2">2 views</option>
                <option value="3">3 views</option>
                <option value="5">5 views</option>
                <option value="10">10 views</option>
                <option value="25">25 views</option>
                <option value="0">Unlimited (until expiry)</option>
              </select>
            </div>
          </div>

          <div class="field">
            <label for="password">Password (optional)</label>
            <input id="password" name="password" type="text" placeholder="Leave empty for no password" />
            <div class="help">If set, the password is required in the browser and in API requests.</div>
          </div>
          <div class="actions">
            <button class="btn" type="submit">Create secure drop</button>
            <a class="btn secondary" href="/docs">View API docs</a>
          </div>
        </form>
      </section>

      <section class="card">
        <h2>How it works</h2>
        <ul class="list">
          <li>Create a secret with an expiry and a view limit.</li>
          <li>Share the human link or the API link.</li>
          <li>The secret is revealed once (or up to your limit), then it’s gone.</li>
        </ul>

        <div class="divider"></div>

        <h2>Agent-friendly by default</h2>
        <p class="muted">Agents can fetch the secret as plain text or JSON. No browser needed.</p>
        <div class="code-block"><pre><code>curl -s -H "Accept: text/plain" \\
  {esc(base_url())}/api/drops/&lt;id&gt;</code></pre></div>
        <div class="help">Use the metadata endpoint to check status without consuming a view.</div>

        <div class="divider"></div>

        <div class="meta">
          <span class="pill">Encrypted at rest</span>
          <span class="pill">Password optional</span>
          <span class="pill">Configurable expiry</span>
          <span class="pill">Configurable view limit</span>
        </div>
      </section>
    </div>
    """
    return page("SecureDrop", body)

@app.post("/create")
def create_from_form():
    source = request.form.to_dict()
    drop, err = build_drop_from_request(source)
    if err:
        msg, code = err
        body = f"""<section class="card"><h1>Could not create drop</h1><div class="notice error">{esc(msg)}</div><div class="actions"><a class="btn secondary" href="/">Back</a></div></section>"""
        return page("Error - SecureDrop", body), code

    human = human_url(drop["id"])
    api = api_url(drop["id"])
    meta = meta_url(drop["id"])
    views_label = "Unlimited (until expiry)" if drop["max_views"] == 0 else ("1 view" if drop["max_views"] == 1 else f"{drop['max_views']} views")
    pw_label = "Yes" if drop["password_required"] else "No"
    title_label = esc(drop.get("title") or "Untitled drop")

    pw_note = ''
    if drop["password_required"]:
        pw_note = '<div class="help">This drop is password-protected. Agents must send <span class="inline-code">X-Drop-Password</span> or <span class="inline-code">?password=...</span>.</div>'

    body = f"""
    <section class="card">
      <p class="pill">Drop created</p>
      <h1>Your secret is ready to share.</h1>
      <p class="muted">Save these links now. The secret content is not shown again on this page.</p>

      <div class="notice ok">
        <strong>{title_label}</strong>
        <div class="meta">
          <span class="pill">Views: {esc(views_label)}</span>
          <span class="pill">Password: {pw_label}</span>
          <span class="pill">Expires: {esc(drop["expires_at"])}</span>
        </div>
      </div>

      <div class="field">
        <label for="humanUrl">Human link</label>
        <div class="copy-row">
          <input id="humanUrl" type="text" readonly value="{esc(human)}" />
          <button class="btn secondary" type="button" onclick="copyValue('humanUrl', this)">Copy</button>
        </div>
      </div>

      <div class="field">
        <label for="apiUrl">Agent/API link (consumes a view)</label>
        <div class="copy-row">
          <input id="apiUrl" type="text" readonly value="{esc(api)}" />
          <button class="btn secondary" type="button" onclick="copyValue('apiUrl', this)">Copy</button>
        </div>
        {pw_note}
      </div>

      <div class="field">
        <label for="metaUrl">Metadata link (does not consume a view)</label>
        <div class="copy-row">
          <input id="metaUrl" type="text" readonly value="{esc(meta)}" />
          <button class="btn secondary" type="button" onclick="copyValue('metaUrl', this)">Copy</button>
        </div>
      </div>

      <div class="divider"></div>

      <h2>Agent example</h2>
      <div class="code-block"><pre><code>curl -s -H "Accept: text/plain" {esc(api)}</code></pre></div>

      <div class="actions">
        <a class="btn" href="{esc(human)}">Open human page</a>
        <a class="btn secondary" href="/">Create another</a>
      </div>
    </section>

    <script>
      async function copyValue(id, btn) {{
        const el = document.getElementById(id);
        const value = el.value;
        try {{
          await navigator.clipboard.writeText(value);
          const old = btn.textContent;
          btn.textContent = 'Copied';
          setTimeout(() => btn.textContent = old, 1200);
        }} catch (e) {{
          el.focus();
          el.select();
          document.execCommand('copy');
        }}
      }}
    </script>
    """
    return page("Drop created - SecureDrop", body)


@app.post("/api/drops")
def api_create_drop():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        if request.form:
            data = request.form.to_dict()
        elif request.data:
            try:
                data = json.loads(request.data.decode("utf-8"))
            except Exception:
                data = {}
        else:
            data = {}

    drop, err = build_drop_from_request(data)
    if err:
        msg, code = err
        return jsonify({"error": "bad_request", "message": msg}), code

    return jsonify({
        "id": drop["id"],
        "human_url": human_url(drop["id"]),
        "api_url": api_url(drop["id"]),
        "meta_url": meta_url(drop["id"]),
        "expires_at": drop["expires_at"],
        "max_views": drop["max_views"],
        "password_required": drop["password_required"],
    }), 201

def render_unavailable(drop):
    title = esc((drop or {}).get("title") or "Secure drop")
    status = drop_status(drop) if drop else "not_found"
    if status == "not_found":
        body = """<section class="card"><p class="pill">Not found</p><h1>Drop not found</h1><p class="muted">This link is invalid, expired, or was never created.</p><div class="actions"><a class="btn secondary" href="/">Create a new drop</a></div></section>"""
        return page("Not found - SecureDrop", body), 404
    if status == "expired":
        body = f"""<section class="card"><p class="pill">Expired</p><h1>{title}</h1><p class="muted">This drop has expired and is no longer available.</p><div class="actions"><a class="btn secondary" href="/">Create a new drop</a></div></section>"""
        return page("Expired - SecureDrop", body), 410
    body = f"""<section class="card"><p class="pill">No views left</p><h1>{title}</h1><p class="muted">This drop has reached its maximum number of views.</p><div class="actions"><a class="btn secondary" href="/">Create a new drop</a></div></section>"""
    return page("Unavailable - SecureDrop", body), 410


def render_password_prompt(drop, error=None):
    title = esc(drop.get("title") or "Secure drop")
    meta = meta_for_drop(drop)
    rem = meta["views_remaining"] if meta["views_remaining"] is not None else "Unlimited"
    err_html = f'<div class="notice error">{esc(error)}</div>' if error else ''
    body = f"""
    <section class="card">
      <p class="pill">Password required</p>
      <h1>{title}</h1>
      <p class="muted">Enter the password to reveal this secret. Revealing it will use one view.</p>
      {err_html}
      <div class="notice">
        <span class="muted">Views remaining: <strong>{esc(str(rem))}</strong> &middot; Expires: <strong>{esc(meta["expires_at"] or "")}</strong></span>
      </div>
      <form method="post" action="/d/{esc(drop['id'])}/reveal">
        <div class="field">
          <label for="password">Password</label>
          <input id="password" name="password" type="password" required autofocus />
        </div>
        <div class="actions">
          <button class="btn" type="submit">Reveal secret</button>
          <a class="btn secondary" href="/">Home</a>
        </div>
      </form>
    </section>
    """
    status = 401 if error else 200
    return page("Password required - SecureDrop", body), status


def render_secret(drop, secret):
    title = esc(drop.get("title") or "Secure drop")
    rem = remaining_views(drop)
    if rem is None:
        consumed_note = "This drop allows unlimited views until it expires."
    elif rem <= 0:
        consumed_note = "This was the last allowed view. The secret is now unavailable."
    else:
        consumed_note = f"Views remaining after this: {rem}."

    body = f"""
    <section class="card">
      <p class="pill">Secret revealed</p>
      <h1>{title}</h1>
      <p class="muted">Copy the secret now. {esc(consumed_note)}</p>
      <div class="secret-box" id="secretBox">{esc(secret)}</div>
      <div class="actions">
        <button class="btn" type="button" onclick="copySecret(this)">Copy secret</button>
        <a class="btn secondary" href="/">Create a new drop</a>
      </div>
      <div class="notice">
        <span class="muted">Expires: <strong>{esc(drop.get('expires_at') or '')}</strong> &middot; Views used: <strong>{esc(str(drop.get('views_used')))}</strong>{'' if rem is None else f' / <strong>{esc(str(drop.get("max_views")))}</strong>'}</span>
      </div>
    </section>
    <script>
      async function copySecret(btn) {{
        const text = document.getElementById('secretBox').innerText;
        try {{
          await navigator.clipboard.writeText(text);
          const old = btn.textContent;
          btn.textContent = 'Copied';
          setTimeout(() => btn.textContent = old, 1200);
        }} catch (e) {{
          const range = document.createRange();
          range.selectNodeContents(document.getElementById('secretBox'));
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
        }}
      }}
    </script>
    """
    return page("Secret - SecureDrop", body)


@app.get("/d/<drop_id>")
def human_drop(drop_id):
    conn = db()
    drop = get_drop(conn, drop_id)
    conn.close()
    if not drop:
        return render_unavailable(None)
    status = drop_status(drop)
    if status != "active":
        return render_unavailable(drop)
    if drop.get("password_hash"):
        # only consume if password is supplied via query param
        pw = request.args.get("password")
        if not pw:
            return render_password_prompt(drop)
        result = consume_drop(drop_id, password_candidate=pw)
        if not result["ok"]:
            if result["status"] in ("password_required", "invalid_password"):
                return render_password_prompt(drop, error="Incorrect password.")
            conn = db()
            fresh = get_drop(conn, drop_id)
            conn.close()
            return render_unavailable(fresh or drop)
        return render_secret(result["drop"], result["secret"])

    result = consume_drop(drop_id)
    if not result["ok"]:
        conn = db()
        fresh = get_drop(conn, drop_id)
        conn.close()
        return render_unavailable(fresh or drop)
    return render_secret(result["drop"], result["secret"])


@app.post("/d/<drop_id>/reveal")
def human_drop_reveal(drop_id):
    conn = db()
    drop = get_drop(conn, drop_id)
    conn.close()
    if not drop:
        return render_unavailable(None)
    status = drop_status(drop)
    if status != "active":
        return render_unavailable(drop)
    password = (request.form.get("password") or "").strip()
    result = consume_drop(drop_id, password_candidate=password)
    if not result["ok"]:
        if result["status"] in ("password_required", "invalid_password"):
            return render_password_prompt(drop, error="Incorrect password." if result["status"] == "invalid_password" else "Password required.")
        conn = db()
        fresh = get_drop(conn, drop_id)
        conn.close()
        return render_unavailable(fresh or drop)
    return render_secret(result["drop"], result["secret"])


@app.route("/api/drops/<drop_id>", methods=["GET", "POST"])
def api_read_drop(drop_id):
    password = extract_password()
    result = consume_drop(drop_id, password_candidate=password)
    if not result["ok"]:
        status = result["status"]
        if status == "not_found":
            return jsonify({"error": "not_found", "message": "Drop not found."}), 404
        if status in ("expired", "consumed"):
            return jsonify({"error": status, "message": f"Drop is {status}."}), 410
        if status in ("password_required", "invalid_password"):
            return jsonify({"error": status, "message": "Password required or incorrect. Use X-Drop-Password header, ?password=, or JSON body field 'password'."}), 401
        return jsonify({"error": "error", "message": "Could not read drop."}), 500

    secret = result["secret"]
    drop = result["drop"]
    rem = remaining_views(drop)
    accept = (request.headers.get("Accept") or "").lower()
    wants_text = "text/plain" in accept or request.args.get("format") == "text"
    if wants_text:
        return app.response_class(secret, mimetype="text/plain; charset=utf-8")
    return jsonify({
        "id": drop_id,
        "secret": secret,
        "title": drop.get("title"),
        "consumed": rem == 0,
        "views_used": drop.get("views_used"),
        "views_remaining": rem,
        "expires_at": drop.get("expires_at"),
    })


@app.route("/api/drops/<drop_id>/read", methods=["GET", "POST"])
def api_read_drop_alias(drop_id):
    return api_read_drop(drop_id)


@app.get("/api/drops/<drop_id>/meta")
def api_drop_meta(drop_id):
    conn = db()
    drop = get_drop(conn, drop_id)
    conn.close()
    if not drop:
        return jsonify({"error": "not_found", "message": "Drop not found."}), 404
    return jsonify(meta_for_drop(drop))


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "app": "securedrop"})


@app.get("/docs")
def docs():
    body = f"""
    <section class="card">
      <p class="pill">API</p>
      <h1>API docs</h1>
      <p class="muted">SecureDrop is built for simple automation. Create a drop, let a human or agent read it, and the drop is consumed automatically.</p>

      <h2>Create a drop</h2>
      <div class="code-block"><pre><code>curl -s -X POST {esc(base_url())}/api/drops \\
  -H "Content-Type: application/json" \\
  -d '{{
    "secret": "my-api-key",
    "title": "Deploy key",
    "ttl_value": 1,
    "ttl_unit": "hours",
    "max_views": 1,
    "password": "optional-password"
  }}'</code></pre></div>
      <p class="help">Fields: <span class="inline-code">secret</span> (required), <span class="inline-code">ttl_minutes</span> or <span class="inline-code">ttl_value</span> + <span class="inline-code">ttl_unit</span>, <span class="inline-code">max_views</span> (1-1000, 0 = unlimited until expiry), <span class="inline-code">password</span>, <span class="inline-code">title</span>.</p>

      <div class="divider"></div>

      <h2>Read a drop (consumes a view)</h2>
      <div class="code-block"><pre><code># JSON response
curl -s {esc(base_url())}/api/drops/&lt;id&gt;

# Plain text (best for agents)
curl -s -H "Accept: text/plain" {esc(base_url())}/api/drops/&lt;id&gt;

# Password-protected drop
curl -s -H "Accept: text/plain" \\
  -H "X-Drop-Password: your-password" \\
  {esc(base_url())}/api/drops/&lt;id&gt;</code></pre></div>

      <div class="divider"></div>

      <h2>Check metadata (does not consume a view)</h2>
      <div class="code-block"><pre><code>curl -s {esc(base_url())}/api/drops/&lt;id&gt;/meta</code></pre></div>

      <div class="divider"></div>

      <h2>Responses</h2>
      <ul class="list">
        <li><span class="inline-code">200</span> — secret returned (view consumed)</li>
        <li><span class="inline-code">401</span> — password required or incorrect</li>
        <li><span class="inline-code">404</span> — drop not found</li>
        <li><span class="inline-code">410</span> — expired or max views reached</li>
      </ul>

      <div class="actions">
        <a class="btn" href="/">Create a drop</a>
      </div>
    </section>
    """
    return page("API docs - SecureDrop", body)


ensure_dirs()
init_db()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
