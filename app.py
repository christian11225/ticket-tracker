"""Ticket Tracker — one overview for all tickets/follow-ups.

Flask + SQLite. TOTP login (first user self-registers via /setup).
Stale-ticket notifications after 3 days without an update.
Schema is prepared for a future admin panel, roles and an AI API
(users.role, ticket_events, api_tokens tables).
"""
import os
import re
import secrets
import socket
import sqlite3
import threading
import time
from datetime import datetime, timedelta

import pyotp
from flask import (Flask, abort, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
_secret = os.environ.get("SECRET_KEY")
if not _secret:
    raise RuntimeError("SECRET_KEY env var is required (no fallback)")
app.secret_key = _secret
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024,
)
# Only trust X-Forwarded-* from our own reverse proxy (Cloudflare tunnel)
from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
    if request.path.startswith("/push/") or request.path.startswith("/share/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp

DB_PATH = os.environ.get("DB_PATH", "/data/tickets.db")
STALE_DAYS = int(os.environ.get("STALE_DAYS", "3"))
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,40}$")

# Optional e-mail alerts (leave SMTP_HOST empty to disable)
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "tickets@localhost")
SMTP_TO = os.environ.get("SMTP_TO", "")  # comma separated

STATUSES = ["open", "in_progress", "waiting_on_user", "done", "cancelled"]
CLOSED_STATUSES = {"done", "cancelled"}
SOURCES = ["topdesk", "outlook", "teams", "verbal", "self", "other"]
THEMES = ["neo-light", "neo-dark", "kerst"]  # first entry is the default theme


def business_days_since(start_iso, end=None):
    """Full working days (Mon-Fri) between start_iso and now."""
    start = datetime.fromisoformat(start_iso)
    end = end or datetime.now()
    days = 0
    d = start.date()
    while d < end.date():
        d += timedelta(days=1)
        if d.weekday() < 5:
            days += 1
    return days


def is_stale(t):
    """Stale when a non-closed ticket has had no update for >= STALE_DAYS working days."""
    if t["status"] in CLOSED_STATUSES:
        return False
    return business_days_since(t["updated_at"]) >= STALE_DAYS


def now():
    return datetime.now().isoformat(timespec="seconds")


def now_pretty():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=10000")
    return con


def init_db():
    con = get_db()
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',   -- prepared: 'admin' / 'user'
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_login TEXT,
            session_version INTEGER NOT NULL DEFAULT 0,
            last_totp_step INTEGER NOT NULL DEFAULT -1
        );
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ref TEXT UNIQUE NOT NULL,            -- unique ticket number, e.g. TKT-4F7K2Q
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'other',
            status TEXT NOT NULL DEFAULT 'open',
            created_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            closed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS ticket_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL REFERENCES tickets(id),
            user_id INTEGER REFERENCES users(id),
            action TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            ticket_id INTEGER REFERENCES tickets(id),
            kind TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            name TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS auth_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            username TEXT NOT NULL DEFAULT '',
            success INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            endpoint TEXT NOT NULL,
            auth TEXT NOT NULL,
            p256dh TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    # migrate older databases
    cols = {r["name"] for r in con.execute("PRAGMA table_info(users)").fetchall()}
    if "session_version" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
    if "last_totp_step" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN last_totp_step INTEGER NOT NULL DEFAULT -1")
    con.commit()
    con.close()


def log_event(con, ticket_id, user_id, action, detail=""):
    con.execute(
        "INSERT INTO ticket_events (ticket_id, user_id, action, detail, created_at) VALUES (?,?,?,?,?)",
        (ticket_id, user_id, action, detail, now()),
    )


def new_ref():
    return "TKT-" + secrets.token_hex(3).upper()


def get_user(username):
    con = get_db()
    row = con.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    con.close()
    return row


def user_count():
    con = get_db()
    n = con.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    con.close()
    return n


def verify_totp(user, code):
    """TOTP verify with replay protection (remember last used time step)."""
    totp = pyotp.TOTP(user["totp_secret"])
    if not totp.verify(code, valid_window=1):
        return False
    step = int(time.time() // 30)
    # accept current or previous window, but never reuse the same step twice
    if step <= user["last_totp_step"]:
        return False
    con = get_db()
    con.execute("UPDATE users SET last_totp_step = ? WHERE id = ?", (step, user["id"]))
    con.commit()
    con.close()
    return True


def login_required(fn):
    def wrapper(*args, **kwargs):
        user = current_user() if "user_id" in session else None
        if user is None or not user["is_active"] or user["session_version"] != session.get("sv", -1):
            session.clear()
            if user_count() == 0:
                return redirect(url_for("setup"))
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    wrapper.__name__ = fn.__name__
    return wrapper


def current_user():
    con = get_db()
    row = con.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    con.close()
    return row


def unread_count(user_id):
    con = get_db()
    n = con.execute(
        "SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND is_read = 0", (user_id,)
    ).fetchone()["c"]
    con.close()
    return n


def get_setting(key, default=""):
    con = get_db()
    row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    con.close()
    return row["value"] if row else default


def set_setting(key, value):
    con = get_db()
    con.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    con.commit()
    con.close()


def smtp_config():
    """SMTP settings from the admin panel (DB, never in git); env vars as fallback."""
    return {
        "host": get_setting("smtp_host") or SMTP_HOST,
        "port": int(get_setting("smtp_port") or SMTP_PORT),
        "user": get_setting("smtp_user") or SMTP_USER,
        "pass": get_setting("smtp_pass") or SMTP_PASS,
        "from": get_setting("smtp_from") or SMTP_FROM,
        "to": get_setting("smtp_to") or SMTP_TO,
    }


def send_alert_email(subject, body):
    cfg = smtp_config()
    if not (cfg["host"] and cfg["to"]):
        return False
    import smtplib
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["from"]
    msg["To"] = cfg["to"]
    msg.set_content(body)
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as s:
        if os.environ.get("SMTP_ALLOW_INSECURE") == "1":
            try:
                s.starttls()
            except smtplib.SMTPNotSupportedError:
                pass
        else:
            s.starttls()  # TLS verplicht
        if cfg["user"]:
            s.login(cfg["user"], cfg["pass"])
        s.send_message(msg)
    return True


def test_smtp_connection():
    """Try to connect + login + send a test mail. Returns (ok, message)."""
    cfg = smtp_config()
    if not cfg["host"]:
        return False, "No SMTP host configured."
    import smtplib
    from email.message import EmailMessage
    try:
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as s:
            if os.environ.get("SMTP_ALLOW_INSECURE") == "1":
                try:
                    s.starttls()
                except smtplib.SMTPNotSupportedError:
                    pass
            else:
                s.starttls()
            if cfg["user"]:
                s.login(cfg["user"], cfg["pass"])
            msg = EmailMessage()
            msg["Subject"] = "[Ticket Tracker] SMTP test"
            msg["From"] = cfg["from"]
            msg["To"] = cfg["to"] or cfg["user"]
            msg.set_content("This is a test message from Ticket Tracker. SMTP works!")
            s.send_message(msg)
        return True, f"Connected to {cfg['host']}:{cfg['port']}, logged in and test mail sent to {cfg['to'] or cfg['user']}."
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


# --- Web Push (browser notifications) ---

def vapid_keys():
    """Generate once, store in DB (never in git). Returns (public, private, subject).

    The public key is a single base64url string of the 65-byte uncompressed
    point (0x04 || X || Y) — that is what the browser expects as applicationServerKey.
    """
    import base64
    pub = get_setting("vapid_public_key")
    priv = get_setting("vapid_private_key")
    if pub and priv:
        try:
            raw = base64.urlsafe_b64decode(pub + "=" * (-len(pub) % 4))
            if len(raw) == 65 and raw[0] == 4:
                return pub, priv, get_setting("vapid_subject") or "mailto:admin@leiden.help"
        except Exception:
            pass  # old/broken format -> regenerate below
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.private_numbers()
    pubn = key.public_key().public_numbers()
    def b64url_bytes(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    priv = b64url_bytes(nums.private_value.to_bytes(32, "big"))
    pub = b64url_bytes(b"\x04" + pubn.x.to_bytes(32, "big") + pubn.y.to_bytes(32, "big"))
    subj = "mailto:admin@leiden.help"
    set_setting("vapid_public_key", pub)
    set_setting("vapid_private_key", priv)
    set_setting("vapid_subject", subj)
    return pub, priv, subj


def send_push(user_ids, title, body):
    """Send a web push notification to all subscriptions of the given users."""
    pub, priv, subj = vapid_keys()
    con = get_db()
    subs = con.execute(
        "SELECT * FROM push_subscriptions WHERE user_id IN (%s)" % ",".join("?" * len(user_ids)),
        user_ids,
    ).fetchall()
    con.close()
    if not subs:
        return 0
    import json as _json
    from pywebpush import webpush, WebPushException
    sent = 0
    for s in subs:
        info = {"endpoint": s["endpoint"], "keys": {"auth": s["auth"], "p256dh": s["p256dh"]}}
        try:
            webpush(info, data=_json.dumps({"title": title, "body": body}),
                    vapid_private_key=priv, vapid_claims={"sub": subj})
            sent += 1
        except WebPushException:
            pass  # e.g. expired subscription
    return sent


def send_daily_digest():
    """Once a day (if enabled in admin panel): e-mail an overview of all open tickets."""
    if get_setting("digest_enabled") != "1":
        return
    today = datetime.now().date().isoformat()
    if get_setting("digest_last_sent") == today:
        return
    con = get_db()
    rows = con.execute(
        "SELECT ref, title, source, status, created_at, updated_at FROM tickets "
        "WHERE status NOT IN ('done','cancelled') ORDER BY updated_at ASC"
    ).fetchall()
    con.close()
    if not rows:
        return
    lines = [f"- {r['ref']} [{r['status']}] {r['title']} (source: {r['source']}, last update: {r['updated_at']})" for r in rows]
    body = "Daily overview of open tickets:\n\n" + "\n".join(lines) + "\n"
    if send_alert_email("[Ticket Tracker] Daily overview — %d open ticket(s)" % len(rows), body):
        set_setting("digest_last_sent", today)


def stale_sweeper():
    """Notify when a ticket is open >= STALE_DAYS working days without any update."""
    while True:
        time.sleep(300)
        today = datetime.now().date().isoformat()
        con = get_db()
        candidates = con.execute(
            "SELECT * FROM tickets WHERE status NOT IN ('done','cancelled')"
        ).fetchall()
        stale = [t for t in candidates if is_stale(t)]
        users = con.execute("SELECT id FROM users WHERE is_active = 1").fetchall()
        for t in stale:
            already = con.execute(
                "SELECT 1 FROM notifications WHERE ticket_id = ? AND kind = 'stale' AND created_at LIKE ?",
                (t["id"], today + "%"),
            ).fetchone()
            if already:
                continue
            msg = f"{t['ref']} '{t['title']}' has been {t['status']} for {STALE_DAYS}+ working days without an update."
            for u in users:
                con.execute(
                    "INSERT INTO notifications (user_id, ticket_id, kind, message, created_at) VALUES (?,?,?,?,?)",
                    (u["id"], t["id"], "stale", msg, now()),
                )
            send_alert_email("[Ticket Tracker] Stale ticket " + t["ref"], msg)
            send_push([u["id"] for u in users], "Stale ticket " + t["ref"], msg)
        con.commit()
        con.close()
        send_daily_digest()


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def csrf_protect(fn):
    def wrapper(*args, **kwargs):
        if request.method in ("POST", "PUT", "DELETE"):
            tok = request.form.get("csrf") or request.headers.get("X-CSRF-Token")
            if not tok or not secrets.compare_digest(tok, session.get("csrf", "")):
                abort(400, "Invalid CSRF token")
        return fn(*args, **kwargs)
    wrapper.__name__ = fn.__name__
    return wrapper


@app.context_processor
def inject_globals():
    theme = request.cookies.get("theme", THEMES[0])
    if theme not in THEMES:
        theme = THEMES[0]
    unread = unread_count(session["user_id"]) if "user_id" in session else 0
    return {"csrf_token": csrf_token, "theme": theme, "themes": THEMES, "unread": unread}


SETUP_TOKEN = os.environ.get("SETUP_TOKEN", "")


@app.route("/setup", methods=["GET", "POST"])
@csrf_protect
def setup():
    if user_count() > 0:
        return redirect(url_for("login"))
    if SETUP_TOKEN and request.args.get("token") != SETUP_TOKEN and request.form.get("token") != SETUP_TOKEN:
        abort(404)
    pending = session.get("setup_secret")
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        totp = (request.form.get("totp") or "").strip()
        if not USERNAME_RE.match(username):
            return render_template("setup.html", error="Username must be 3-40 characters: letters, numbers, - or _."), 400
        if len(password) < 8:
            return render_template("setup.html", error="Password must be at least 8 characters."), 400
        if not pending or not pyotp.TOTP(pending).verify(totp, valid_window=1):  # setup: fresh secret, no replay concern
            return render_template("setup.html", error="Invalid TOTP code."), 400
        con = get_db()
        cur = con.execute(
            "INSERT INTO users (username, password_hash, totp_secret, role, created_at) VALUES (?,?,?,?,?)",
            (username, generate_password_hash(password), pending, "admin", now()),
        )
        con.commit()
        uid = cur.lastrowid
        con.close()
        session.pop("setup_secret", None)
        session["user_id"] = uid
        session["sv"] = 0
        return redirect(url_for("dashboard"))
    if not pending:
        pending = pyotp.random_base32()
        session["setup_secret"] = pending
    otpauth = pyotp.totp.TOTP(pending).provisioning_uri(name="TicketTracker", issuer_name="Ticket Tracker")
    qr_data = None
    try:
        import qrcode
        import io, base64
        img = qrcode.make(otpauth)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        qr_data = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
    except Exception:
        pass
    return render_template("setup.html", otpauth=otpauth, qr_data=qr_data, secret=pending)


# --- Brute-force protection (fail2ban-style, in-app) ---
MAX_FAILS = 5
FAIL_WINDOW = 600  # seconds


def auth_fails(ip, username):
    con = get_db()
    cutoff = (datetime.now() - timedelta(seconds=FAIL_WINDOW)).isoformat(timespec="seconds")
    rows = con.execute(
        "SELECT ip, username FROM auth_attempts WHERE success = 0 AND created_at > ?",
        (cutoff,),
    ).fetchall()
    con.close()
    by_ip = sum(1 for r in rows if r["ip"] == ip)
    by_user = sum(1 for r in rows if r["username"].lower() == username.lower())
    return max(by_ip, by_user)


def log_auth_attempt(ip, username, success):
    con = get_db()
    con.execute(
        "INSERT INTO auth_attempts (ip, username, success, created_at) VALUES (?,?,?,?)",
        (ip, username, 1 if success else 0, now()),
    )
    con.commit()
    con.close()


def clear_auth_attempts(ip, username):
    con = get_db()
    con.execute("DELETE FROM auth_attempts WHERE ip = ? OR lower(username) = lower(?)", (ip, username))
    con.commit()
    con.close()


def too_many_attempts(ip, username):
    """True (with retry-after seconds) when this ip/username is temporarily blocked."""
    fails = auth_fails(ip, username)
    if fails >= MAX_FAILS:
        con = get_db()
        row = con.execute(
            "SELECT created_at FROM auth_attempts WHERE success = 0 AND (ip = ? OR lower(username) = lower(?)) "
            "ORDER BY created_at DESC LIMIT 1",
            (ip, username),
        ).fetchone()
        con.close()
        retry = FAIL_WINDOW - int((datetime.now() - datetime.fromisoformat(row["created_at"])).total_seconds())
        return True, max(retry, 1)
    return False, 0


@app.route("/login", methods=["GET", "POST"])
@csrf_protect
def login():
    if user_count() == 0:
        return redirect(url_for("setup"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        totp = (request.form.get("totp") or "").strip()
        ip = request.remote_addr or "unknown"
        blocked, retry = too_many_attempts(ip, username)
        if blocked:
            return render_template("login.html",
                                   error=f"Too many failed attempts. Try again in {retry // 60 + 1} minute(s)."), 429
        user = get_user(username)
        if user and user["is_active"] and check_password_hash(user["password_hash"], password) \
                and verify_totp(user, totp):
            log_auth_attempt(ip, username, True)
            clear_auth_attempts(ip, username)
            con = get_db()
            con.execute("UPDATE users SET last_login = ? WHERE id = ?", (now(), user["id"]))
            con.commit()
            con.close()
            session["user_id"] = user["id"]
            session["sv"] = user["session_version"]
            return redirect(url_for("dashboard"))
        log_auth_attempt(ip, username, False)
        return render_template("login.html", error="Invalid username, password or TOTP code."), 401
    return render_template("login.html")


@app.route("/reset", methods=["GET", "POST"])
@csrf_protect
def reset():
    """Password reset with username + TOTP code (no e-mail needed)."""
    if user_count() == 0:
        return redirect(url_for("setup"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        totp = (request.form.get("totp") or "").strip()
        new_password = request.form.get("new_password") or ""
        ip = request.remote_addr or "unknown"
        blocked, retry = too_many_attempts(ip, username)
        if blocked:
            return render_template("reset.html",
                                   error=f"Too many failed attempts. Try again in {retry // 60 + 1} minute(s)."), 429
        user = get_user(username)
        if user and user["is_active"] and verify_totp(user, totp):
            if len(new_password) < 8:
                log_auth_attempt(ip, username, False)
                return render_template("reset.html", error="Password must be at least 8 characters."), 400
            con = get_db()
            con.execute("UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
                        (generate_password_hash(new_password), user["id"]))
            con.commit()
            con.close()
            session["sv"] = user["session_version"] + 1
            log_auth_attempt(ip, username, True)
            clear_auth_attempts(ip, username)
            return render_template("login.html", ok="Password changed. Log in with your new password and TOTP code.")
        log_auth_attempt(ip, username, False)
        return render_template("reset.html", error="Invalid username or TOTP code."), 401
    return render_template("reset.html")


@app.route("/logout", methods=["POST"])
@csrf_protect
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/theme", methods=["POST"])
@login_required
@csrf_protect
def set_theme():
    theme = request.form.get("theme", "")
    resp = redirect(url_for("dashboard"))
    if theme in THEMES:
        resp.set_cookie("theme", theme)
    return resp


SORTABLE = {"ref", "title", "source", "status", "created_at", "updated_at"}


def fmt_dt(iso):
    """'2026-12-16T20:14:03' -> 'wed 16-12-2026 20:14' (no seconds, lowercase weekday)."""
    try:
        dt = datetime.fromisoformat(iso)
        return f"{dt.strftime('%a').lower()} {dt.strftime('%d-%m-%Y %H:%M')}"
    except (ValueError, TypeError):
        return iso or ""


app.add_template_filter(fmt_dt, "fmt_dt")


@app.route("/")
@login_required
def dashboard():
    status_filter = request.args.get("status", "")
    sort = request.args.get("sort", "created_at")
    direction = request.args.get("dir", "desc")
    if sort not in SORTABLE:
        sort = "created_at"
    if direction not in ("asc", "desc"):
        direction = "desc"
    order = f"ORDER BY {sort} {direction.upper()}, id DESC"
    con = get_db()
    if status_filter in STATUSES:
        rows = con.execute(f"SELECT * FROM tickets WHERE status = ? {order}", (status_filter,)).fetchall()
    else:
        rows = con.execute(f"SELECT * FROM tickets {order}").fetchall()
    notifs = con.execute(
        "SELECT * FROM notifications WHERE user_id = ? AND is_read = 0 ORDER BY created_at DESC LIMIT 20",
        (session["user_id"],),
    ).fetchall()
    con.close()
    stale_refs = {t["ref"] for t in rows if is_stale(t)}
    return render_template(
        "dashboard.html", tickets=rows, statuses=STATUSES, sources=SOURCES,
        status_filter=status_filter, notifications=notifs, unread=unread_count(session["user_id"]),
        stale_refs=stale_refs, stale_days=STALE_DAYS, user=current_user(),
        sort=sort, direction=direction,
    )


@app.route("/ticket/new", methods=["GET", "POST"])
@login_required
@csrf_protect
def new_ticket():
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        description = (request.form.get("description") or "").strip()
        source = request.form.get("source") or "other"
        if not title:
            return render_template("new_ticket.html", sources=SOURCES, error="Title is required."), 400
        if source not in SOURCES:
            source = "other"
        con = get_db()
        ref = new_ref()
        ts = now()
        cur = con.execute(
            "INSERT INTO tickets (ref, title, description, source, status, created_by, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (ref, title, description, source, "open", session["user_id"], ts, ts),
        )
        log_event(con, cur.lastrowid, session["user_id"], "created", f"source={source}")
        con.commit()
        con.close()
        return redirect(url_for("ticket_detail", ref=ref))
    return render_template("new_ticket.html", sources=SOURCES)


@app.route("/ticket/<ref>")
@login_required
def ticket_detail(ref):
    con = get_db()
    t = con.execute("SELECT * FROM tickets WHERE ref = ?", (ref,)).fetchone()
    if t is None:
        con.close()
        abort(404)
    events = con.execute(
        "SELECT e.*, u.username FROM ticket_events e LEFT JOIN users u ON u.id = e.user_id "
        "WHERE e.ticket_id = ? ORDER BY e.created_at DESC", (t["id"],),
    ).fetchall()
    con.close()
    return render_template("ticket_detail.html", t=t, events=events, statuses=STATUSES,
                           user=current_user())


@app.route("/ticket/<ref>/update", methods=["POST"])
@login_required
@csrf_protect
def update_ticket(ref):
    con = get_db()
    t = con.execute("SELECT * FROM tickets WHERE ref = ?", (ref,)).fetchone()
    if t is None:
        con.close()
        abort(404)
    status = request.form.get("status") or t["status"]
    note = (request.form.get("note") or "").strip()
    if status not in STATUSES:
        status = t["status"]
    ts = now()
    # Description is an append-only logbook: new text is appended with a
    # timestamp and can never be edited afterwards.
    description = t["description"]
    changed = status != t["status"]
    if note:
        entry = f"[{now_pretty()}] {note}"
        description = (description + "\n" + entry) if description else entry
        log_event(con, t["id"], session["user_id"], "note", note)
        changed = True
    if not changed:
        con.close()
        return redirect(url_for("ticket_detail", ref=ref))
    closed_at = ts if status in CLOSED_STATUSES and not t["closed_at"] else t["closed_at"]
    con.execute(
        "UPDATE tickets SET status = ?, description = ?, updated_at = ?, closed_at = ? WHERE id = ?",
        (status, description, ts, closed_at, t["id"]),
    )
    if status != t["status"]:
        log_event(con, t["id"], session["user_id"], "updated", f"status={t['status']} -> {status}")
    con.commit()
    con.close()
    return redirect(url_for("ticket_detail", ref=ref))


@app.route("/notifications")
@login_required
def notifications():
    con = get_db()
    rows = con.execute(
        "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 100",
        (session["user_id"],),
    ).fetchall()
    con.close()
    return render_template("notifications.html", notifications=rows, user=current_user())


@app.route("/notifications/read", methods=["POST"])
@login_required
@csrf_protect
def notifications_read():
    con = get_db()
    con.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (session["user_id"],))
    con.commit()
    con.close()
    return redirect(url_for("dashboard"))


@app.route("/health")
def health():
    return jsonify({"ok": True})


@app.route("/sw.js")
def service_worker():
    return app.send_static_file("sw.js"), 200, {"Content-Type": "application/javascript",
                                               "Service-Worker-Allowed": "/"}


@app.route("/push/vapid-public")
@login_required
def vapid_public():
    pub, _, _ = vapid_keys()
    return jsonify({"publicKey": pub})


PUSH_HOSTS = {
    "fcm.googleapis.com", "updates.push.services.mozilla.com",
    "web.push.apple.com", "notify.windows.com", "wns2-am3p.notify.windows.com",
}


def valid_push_endpoint(endpoint):
    import ipaddress
    from urllib.parse import urlparse
    try:
        u = urlparse(endpoint)
    except ValueError:
        return False
    if u.scheme != "https" or not u.hostname or u.hostname.lower() not in PUSH_HOSTS:
        return False
    try:
        for info in socket.getaddrinfo(u.hostname, 443, proto=socket.IPPROTO_TCP):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
    except socket.gaierror:
        return False
    return True


@app.route("/push/subscribe", methods=["POST"])
@login_required
@csrf_protect
def push_subscribe():
    if not request.is_json:
        return jsonify({"error": "JSON required"}), 415
    data = request.get_json(silent=True) or {}
    endpoint = (data.get("endpoint") or "").strip()
    keys = data.get("keys") or {}
    if not endpoint or not keys.get("auth") or not keys.get("p256dh"):
        return jsonify({"error": "invalid subscription"}), 400
    if not valid_push_endpoint(endpoint):
        return jsonify({"error": "endpoint not allowed"}), 400
    con = get_db()
    con.execute("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?",
                (session["user_id"], endpoint))
    con.execute(
        "INSERT INTO push_subscriptions (user_id, endpoint, auth, p256dh, created_at) VALUES (?,?,?,?,?)",
        (session["user_id"], endpoint, keys["auth"], keys["p256dh"], now()),
    )
    con.commit()
    con.close()
    return jsonify({"ok": True})


@app.route("/push/unsubscribe", methods=["POST"])
@login_required
def push_unsubscribe():
    data = request.get_json(force=True)
    con = get_db()
    con.execute("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?",
                (session["user_id"], data.get("endpoint", "")))
    con.commit()
    con.close()
    return jsonify({"ok": True})


def admin_required(fn):
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        u = current_user()
        if u is None or not u["is_active"] or u["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    wrapper.__name__ = fn.__name__
    return wrapper


@app.route("/admin", methods=["GET", "POST"])
@admin_required
@csrf_protect
def admin():
    if request.method == "POST":
        for key in ("smtp_host", "smtp_port", "smtp_user", "smtp_from", "smtp_to"):
            set_setting(key, (request.form.get(key) or "").strip())
        if request.form.get("smtp_pass"):
            set_setting("smtp_pass", request.form.get("smtp_pass").strip())
        set_setting("digest_enabled", "1" if request.form.get("digest_enabled") else "0")
        return redirect(url_for("admin", saved=1))
    con = get_db()
    users = con.execute("SELECT id, username, role, is_active, last_login, created_at FROM users ORDER BY created_at").fetchall()
    sub_count = con.execute("SELECT COUNT(*) AS c FROM push_subscriptions").fetchone()["c"]
    con.close()
    cfg = smtp_config()
    settings = {
        "smtp_host": get_setting("smtp_host"), "smtp_port": get_setting("smtp_port"),
        "smtp_user": get_setting("smtp_user"), "smtp_pass": get_setting("smtp_pass"),
        "smtp_from": get_setting("smtp_from"), "smtp_to": get_setting("smtp_to"),
        "digest_enabled": get_setting("digest_enabled") == "1",
    }
    return render_template("admin.html", users=users, sub_count=sub_count, settings=settings,
                           cfg=cfg, saved=request.args.get("saved") == "1", user=current_user())


@app.route("/admin/smtp/test", methods=["POST"])
@admin_required
@csrf_protect
def admin_smtp_test():
    ok, msg = test_smtp_connection()
    return render_template("admin.html", users=[], sub_count=0, settings={
        "smtp_host": get_setting("smtp_host"), "smtp_port": get_setting("smtp_port"),
        "smtp_user": get_setting("smtp_user"), "smtp_pass": get_setting("smtp_pass"),
        "smtp_from": get_setting("smtp_from"), "smtp_to": get_setting("smtp_to"),
        "digest_enabled": get_setting("digest_enabled") == "1",
    }, cfg=smtp_config(), test_result=(ok, msg), user=current_user())


init_db()


def start_sweeper_once():
    import fcntl
    lockfile = os.path.join(os.path.dirname(DB_PATH) or ".", ".sweeper.lock")
    fh = open(lockfile, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return  # another worker owns the sweeper
    threading.Thread(target=stale_sweeper, daemon=True).start()


start_sweeper_once()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
