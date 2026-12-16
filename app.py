"""Ticket Tracker — one overview for all tickets/follow-ups.

Flask + SQLite. TOTP login (first user self-registers via /setup).
Stale-ticket notifications after 3 days without an update.
Schema is prepared for a future admin panel, roles and an AI API
(users.role, ticket_events, api_tokens tables).
"""
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta

import pyotp
from flask import (Flask, abort, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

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
THEMES = ["neo-light", "neo-dark"]  # first entry is the default theme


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
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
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
            last_login TEXT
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
        """
    )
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


def login_required(fn):
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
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


def send_alert_email(subject, body):
    if not (SMTP_HOST and SMTP_TO):
        return False
    import smtplib
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_FROM
    msg["To"] = SMTP_TO
    msg.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as s:
        s.starttls()
        if SMTP_USER:
            s.login(SMTP_USER, SMTP_PASS)
        s.send_message(msg)
    return True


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
        con.commit()
        con.close()


@app.context_processor
def inject_globals():
    theme = request.cookies.get("theme", THEMES[0])
    if theme not in THEMES:
        theme = THEMES[0]
    unread = unread_count(session["user_id"]) if "user_id" in session else 0
    return {"theme": theme, "themes": THEMES, "unread": unread}


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if user_count() > 0:
        return redirect(url_for("login"))
    pending = session.get("setup_secret")
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        totp = (request.form.get("totp") or "").strip()
        if not USERNAME_RE.match(username):
            return render_template("setup.html", error="Username must be 3-40 characters: letters, numbers, - or _."), 400
        if len(password) < 8:
            return render_template("setup.html", error="Password must be at least 8 characters."), 400
        if not pending or not pyotp.TOTP(pending).verify(totp, valid_window=1):
            return render_template("setup.html", error="Invalid TOTP code."), 400
        con = get_db()
        con.execute(
            "INSERT INTO users (username, password_hash, totp_secret, role, created_at) VALUES (?,?,?,?,?)",
            (username, generate_password_hash(password), pending, "admin", now()),
        )
        con.commit()
        con.close()
        session.pop("setup_secret", None)
        session["user_id"] = 1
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


@app.route("/login", methods=["GET", "POST"])
def login():
    if user_count() == 0:
        return redirect(url_for("setup"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        totp = (request.form.get("totp") or "").strip()
        user = get_user(username)
        if user and user["is_active"] and check_password_hash(user["password_hash"], password) \
                and pyotp.TOTP(user["totp_secret"]).verify(totp, valid_window=1):
            con = get_db()
            con.execute("UPDATE users SET last_login = ? WHERE id = ?", (now(), user["id"]))
            con.commit()
            con.close()
            session["user_id"] = user["id"]
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Invalid username, password or TOTP code."), 401
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/theme", methods=["POST"])
@login_required
def set_theme():
    theme = request.form.get("theme", "")
    resp = redirect(request.referrer or url_for("dashboard"))
    if theme in THEMES:
        resp.set_cookie("theme", theme)
    return resp


@app.route("/")
@login_required
def dashboard():
    status_filter = request.args.get("status", "")
    con = get_db()
    if status_filter in STATUSES:
        rows = con.execute(
            "SELECT * FROM tickets WHERE status = ? ORDER BY updated_at ASC", (status_filter,)
        ).fetchall()
    else:
        rows = con.execute("SELECT * FROM tickets ORDER BY updated_at ASC").fetchall()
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
    )


@app.route("/ticket/new", methods=["GET", "POST"])
@login_required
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
def notifications_read():
    con = get_db()
    con.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (session["user_id"],))
    con.commit()
    con.close()
    return redirect(url_for("dashboard"))


@app.route("/health")
def health():
    return jsonify({"ok": True})


init_db()
threading.Thread(target=stale_sweeper, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
