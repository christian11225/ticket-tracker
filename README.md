# Ticket Tracker

One overview for all your tickets and follow-ups — whether they arrive via
Topdesk, Outlook, Teams, a hallway conversation or your own ideas.

## Features

- **Ticket table**: ref, title, source, status, created, last updated
- **Unique ref per ticket** (e.g. `TKT-4F7K2Q`), shown in white next to the
  title — copy it and paste it as white text into an email; searching your
  mailbox for the ref finds that mail instantly
- **Statuses**: open / in progress / waiting on user / done / cancelled
- **Stale alerts**: a ticket open >= 3 working days without an update triggers
  an in-app alert, a browser push notification and (if SMTP is configured) an
  e-mail — one per ticket per day
- **Browser push notifications** (Web Push / VAPID): enable via the 🔔 button
  in the top bar; stale tickets then also pop up as a system notification
- **Admin panel** (`/admin`, role `admin`): SMTP settings (stored in the app DB
  on the server only — never in git), a "test SMTP connection" button, a daily
  e-mail overview of all open tickets, user list and push-subscription count
- **Login with password + TOTP** (authenticator app); first visit runs a
  self-service setup where you create the admin account and enroll TOTP
- **Theme switcher** (`neo-light` default + `neo-dark`; more themes can be added in
  `static/themes/`)
- Fully in English

## Future-proof schema

The database is already prepared for a later admin panel, roles and an AI API:
`users.role`, `ticket_events` (audit trail), `notifications` and `api_tokens`
tables exist from day one.

## Run (Docker)

```bash
cp .env.example .env   # or just: echo "SECRET_KEY=$(openssl rand -hex 32)" > .env
docker compose up -d --build
```

App listens on port 8080. SQLite DB lives in `./data/tickets.db` (volume).

Env vars: `SECRET_KEY` (required), `DB_PATH`, `STALE_DAYS` (default 3),
optional `SMTP_HOST/PORT/USER/PASS/FROM/TO` for e-mail alerts.

## Tech

Python 3.13, Flask, SQLite, pyotp, qrcode — no JavaScript frameworks.
