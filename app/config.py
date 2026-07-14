import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent          # .../passwordless-auth/app
PROJECT_ROOT = BASE_DIR.parent                        # .../passwordless-auth

# Relying Party settings for WebAuthn. RP_ID must be a domain (no scheme/port);
# for local dev this is "localhost". In production it must match the site's
# registrable domain exactly, e.g. "portal.stemi-security.gh".
RP_ID = os.environ.get("RP_ID", "localhost")
RP_NAME = os.environ.get("RP_NAME", "Stemi Security Portal")
ORIGIN = os.environ.get("ORIGIN", "http://localhost:8000")

# Only for local dev. In real deployment load this from an environment
# variable / secrets manager, never hardcode it.
SESSION_SECRET = os.environ.get("SESSION_SECRET", "dev-only-secret-change-me")

DB_PATH = os.environ.get("DB_PATH", str(PROJECT_ROOT / "webauthn_demo.db"))
