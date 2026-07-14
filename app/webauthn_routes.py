from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json_dict
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from . import config, db

router = APIRouter(prefix="/webauthn", tags=["webauthn"])


class UsernameBody(BaseModel):
    username: str


class CredentialBody(BaseModel):
    credential: dict


@router.post("/register/options")
def register_options(body: UsernameBody, request: Request):
    username = body.username.strip()
    if not username:
        raise HTTPException(400, "username required")

    user = db.get_or_create_user(username)
    existing = db.get_credentials_for_user(user["id"])

    options = generate_registration_options(
        rp_id=config.RP_ID,
        rp_name=config.RP_NAME,
        user_name=username,
        user_display_name=user["display_name"],
        # A resident/discoverable key lets the browser offer this account
        # without the user typing a username first (true "passwordless").
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["credential_id"]))
            for c in existing
        ],
    )

    # Challenge must be single-use and verified server-side on completion.
    # Stored in the signed session cookie so it can't be tampered with
    # or replayed across a different registration attempt.
    request.session["reg_challenge"] = bytes_to_base64url(options.challenge)
    request.session["reg_username"] = username

    return options_to_json_dict(options)


@router.post("/register/verify")
def register_verify(body: CredentialBody, request: Request):
    challenge_b64 = request.session.get("reg_challenge")
    username = request.session.get("reg_username")
    if not challenge_b64 or not username:
        raise HTTPException(400, "no registration in progress")

    user = db.get_user_by_username(username)
    if not user:
        raise HTTPException(400, "unknown user")

    try:
        verification = verify_registration_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge_b64),
            expected_rp_id=config.RP_ID,
            expected_origin=config.ORIGIN,
        )
    except Exception as exc:
        raise HTTPException(400, f"registration verification failed: {exc}")

    db.add_credential(
        credential_id=bytes_to_base64url(verification.credential_id),
        user_id=user["id"],
        public_key=verification.credential_public_key,
        sign_count=verification.sign_count,
        device_type=verification.credential_device_type,
        backed_up=verification.credential_backed_up,
    )

    request.session.pop("reg_challenge", None)
    request.session.pop("reg_username", None)

    return {"verified": True}


@router.post("/login/options")
def login_options(body: UsernameBody, request: Request):
    username = body.username.strip()
    user = db.get_user_by_username(username)
    if not user:
        # Deliberately do NOT reveal whether the username exists via a
        # different error message/shape -- avoids username enumeration.
        raise HTTPException(400, "no such account or no credentials registered")

    creds = db.get_credentials_for_user(user["id"])
    if not creds:
        raise HTTPException(400, "no such account or no credentials registered")

    options = generate_authentication_options(
        rp_id=config.RP_ID,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["credential_id"]))
            for c in creds
        ],
        user_verification=UserVerificationRequirement.PREFERRED,
    )

    request.session["auth_challenge"] = bytes_to_base64url(options.challenge)
    request.session["auth_username"] = username

    return options_to_json_dict(options)


@router.post("/login/verify")
def login_verify(body: CredentialBody, request: Request):
    challenge_b64 = request.session.get("auth_challenge")
    username = request.session.get("auth_username")
    if not challenge_b64 or not username:
        raise HTTPException(400, "no login in progress")

    credential_id = body.credential.get("id")
    stored = db.get_credential(credential_id) if credential_id else None
    if not stored:
        raise HTTPException(400, "unknown credential")

    try:
        verification = verify_authentication_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge_b64),
            expected_rp_id=config.RP_ID,
            expected_origin=config.ORIGIN,
            credential_public_key=stored["public_key"],
            credential_current_sign_count=stored["sign_count"],
        )
    except Exception as exc:
        raise HTTPException(400, f"login verification failed: {exc}")

    # Sign-count check is what catches cloned authenticators: if a
    # duplicated credential is used elsewhere, the counters diverge and a
    # future auth here will report a count that didn't increase as expected.
    db.update_sign_count(credential_id, verification.new_sign_count)

    request.session.pop("auth_challenge", None)
    request.session.pop("auth_username", None)
    request.session["user"] = username
    request.session["auth_method"] = "webauthn"

    return {"verified": True, "username": username}
