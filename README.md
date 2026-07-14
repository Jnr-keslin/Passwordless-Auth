# Passwordless Authentication Demo (CY384)

A working comparison of two passwordless login flows, built for a university cybersecurity assignment:

- **`/webauthn-demo`** — real FIDO2/WebAuthn passkey registration & login (`app/webauthn_routes.py`). No password or shared secret is ever transmitted or stored.
- **`/weak-demo`** — an intentionally weak magic-link flow (`app/weak_routes.py`), with each missing security control documented in the code, used as the "insecure" side of the comparison.

## Prerequisites

- **Python 3.10+** — check with `python --version`
- **A browser that supports WebAuthn** — current Chrome, Edge, Firefox, or Safari. Needed only for the `/webauthn-demo`; the `/weak-demo` works in any browser.
- **A platform authenticator or security key**, to actually register a passkey — Windows Hello, Touch ID, or a hardware key (e.g. YubiKey). Without one, you can still read the code and run the weak-demo attacks, but you won't be able to complete the WebAuthn ceremony.
- **git**, to clone the repo.

No database server, Docker, or other external services are required — it uses a local SQLite file that's created automatically on first run.

## Quick start

```bash
git clone <your-repo-url>
cd passwordless-auth

python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Windows (cmd.exe)
.venv\Scripts\activate.bat
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt

uvicorn app.main:app --reload
```

Then open **http://localhost:8000** in your browser (must be `localhost`, not `127.0.0.1` — see [Configuration](#configuration) below).

To stop the server: `Ctrl+C`. To leave the virtual environment: `deactivate`.

## Using it

1. From the homepage, pick a demo.
2. **WebAuthn demo**: enter any username, click "Register new passkey", and follow your browser/OS prompt (Windows Hello, Touch ID, security key, etc.) to create a passkey. Then use "Login with passkey" with the same username to sign in with no password.
3. **Weak demo**: enter a username and click "Request magic link". The server returns the link directly on the page (standing in for an email you'd normally receive). Visit the link to log in — then try visiting the *same* link again, or requesting several links and guessing others' 6-digit tokens, to see the vulnerabilities described in `app/weak_routes.py` play out.
4. Both flows land on `/dashboard`, which shows who's logged in and which method was used.

## Configuration

All settings are environment variables with sensible localhost defaults (see `app/config.py`):

| Variable | Default | Purpose |
|---|---|---|
| `RP_ID` | `localhost` | WebAuthn Relying Party ID — must equal the domain the app is served from (no scheme/port) |
| `RP_NAME` | `Stemi Security Portal` | Display name shown by the browser's passkey prompt |
| `ORIGIN` | `http://localhost:8000` | Full origin the app is served from — must exactly match what's in the browser's address bar or WebAuthn verification will fail |
| `SESSION_SECRET` | a dev-only placeholder | Signs the session cookie. Set this to a random value yourself for anything beyond local testing |
| `DB_PATH` | `<project root>/webauthn_demo.db` | SQLite file location |

If you run on a different port, update **both** the run command and `ORIGIN` together, e.g.:

```bash
# macOS / Linux
ORIGIN=http://localhost:8010 uvicorn app.main:app --reload --port 8010

# Windows (PowerShell)
$env:ORIGIN = "http://localhost:8010"
uvicorn app.main:app --reload --port 8010
```

WebAuthn only works over `localhost` or HTTPS — it will not work over plain `http://` on any other hostname. If you deploy this somewhere for a live demo, put it behind HTTPS and set `RP_ID`/`ORIGIN` to match the real domain.

## Project layout

```
app/
  main.py               FastAPI app: page routes, session middleware, logout
  config.py             RP_ID / RP_NAME / ORIGIN / session secret / DB path
  db.py                 SQLite storage (users, credentials, weak magic_links)
  webauthn_routes.py    /webauthn/register/* and /webauthn/login/* — the secure flow
  weak_routes.py        /weak/* — the deliberately broken comparator, with vulnerabilities documented inline
  templates/            Jinja2 pages (index, webauthn demo, weak demo, dashboard)
  static/webauthn-client.js   browser-side WebAuthn glue (base64url <-> ArrayBuffer conversion)
requirements.txt
.gitignore
```

`.venv/` and the SQLite database file are git-ignored — anyone cloning the repo creates their own venv and gets a fresh empty database on first run (tables are created automatically at startup).

## Troubleshooting

- **"origin mismatch" / registration or login verification fails** — the `ORIGIN` setting doesn't match the browser's actual address bar URL. Check you're on `http://localhost:<port>` exactly, and that `ORIGIN` was set to match if you changed the port.
- **Passkey prompt never appears** — the browser tab must be a real, focused window (not an automated/headless browser or an embedded preview pane) and the machine needs an available authenticator (Windows Hello configured, a plugged-in security key, etc.).
- **Port already in use** — pick a different `--port` and update `ORIGIN` to match, per [Configuration](#configuration).
- **Database looks stale / weird state during testing** — delete `webauthn_demo.db` (in the project root) and restart the server; it's recreated automatically.

## Suggested next steps for the assignment

1. Get register/login working end-to-end for one browser + one authenticator (Windows Hello is easiest to demo).
2. Walk through `weak_routes.py` and actually carry out each listed attack (token brute force, replay, link reuse) against the weak demo — screenshot/log the results for the report.
3. Write the STRIDE-style threat model comparing both flows using what you observed.
4. Optional hardening ideas for more "advanced" depth: rate limiting, attestation policy, resident-key/discoverable-credential login (no username field at all), WebAuthn conditional UI (autofill).

## Disclaimer

`app/weak_routes.py` is deliberately insecure and exists only for this academic comparison. Do not reuse it, or deploy this project publicly with real user data.
