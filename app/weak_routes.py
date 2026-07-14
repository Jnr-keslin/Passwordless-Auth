"""
Intentionally weak passwordless comparator ("magic link").

This exists ONLY so the report/demo can point at concrete, working
vulnerabilities and contrast them against the WebAuthn flow in
webauthn_routes.py. Do not reuse this code outside the lab.

Deliberate weaknesses (each is a talking point for the security evaluation):
  1. Token generated with `random` (non-CSPRNG) as a short 6-digit numeric
     string -> only ~900,000 possibilities, brute-forceable.
  2. No expiry stored or checked -> a token is valid forever.
  3. No single-use enforcement -> the same token can be replayed indefinitely.
  4. No rate limiting on /weak/request-link -> allows enumeration and
     brute-force of the guessable tokens above.
  5. The "email" is never actually sent out-of-band; the link is handed
     straight back in the HTTP response, simulating an attacker who has
     any read access to the response/logs/network path.
  6. The token is not bound to the requesting session, device, or IP,
     and it carries no origin binding the way a WebAuthn signature does
     -> a phished/forwarded link works identically for anyone who has it.
"""

import random
import string

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from . import db

router = APIRouter(prefix="/weak", tags=["weak-magic-link"])


class UsernameBody(BaseModel):
    username: str


def _generate_weak_token() -> str:
    # Weakness (1): predictable PRNG, small keyspace.
    return "".join(random.choice(string.digits) for _ in range(6))


@router.post("/request-link")
def request_link(body: UsernameBody):
    username = body.username.strip()
    if not username:
        raise HTTPException(400, "username required")

    db.get_or_create_user(username)
    token = _generate_weak_token()
    db.create_magic_link(token, username)

    # In a real system this would be emailed. Here we return it directly
    # so the demo doesn't need an SMTP server -- but note this also
    # stands in for "attacker intercepted the link".
    return {"magic_link": f"/weak/consume/{token}"}


@router.get("/consume/{token}")
def consume_link(token: str, request: Request):
    record = db.get_magic_link(token)
    if not record:
        raise HTTPException(400, "invalid token")

    # Weakness (2) + (3): no created_at expiry check, no "used" flag
    # checked/set here, so this same URL keeps working after this call.

    request.session["user"] = record["username"]
    request.session["auth_method"] = "weak-magic-link"
    return RedirectResponse(url="/dashboard")
