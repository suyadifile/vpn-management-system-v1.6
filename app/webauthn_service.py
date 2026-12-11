"""Thin adapter around Duo Labs' py_webauthn package.

No WebAuthn protocol parsing or signature verification is implemented here.
"""
import json
from app.config import settings


def _library():
    try:
        from webauthn import (
            generate_registration_options,
            verify_registration_response,
            generate_authentication_options,
            verify_authentication_response,
            options_to_json,
        )
        from webauthn.helpers.structs import (
            AuthenticatorSelectionCriteria,
            ResidentKeyRequirement,
            UserVerificationRequirement,
            PublicKeyCredentialDescriptor,
        )
    except ImportError as exc:
        raise RuntimeError("The pinned 'webauthn' dependency is not installed") from exc
    return {
        "generate_registration_options": generate_registration_options,
        "verify_registration_response": verify_registration_response,
        "generate_authentication_options": generate_authentication_options,
        "verify_authentication_response": verify_authentication_response,
        "options_to_json": options_to_json,
        "AuthenticatorSelectionCriteria": AuthenticatorSelectionCriteria,
        "ResidentKeyRequirement": ResidentKeyRequirement,
        "UserVerificationRequirement": UserVerificationRequirement,
        "PublicKeyCredentialDescriptor": PublicKeyCredentialDescriptor,
    }


def b64url_encode(value: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    import base64
    import re
    if not isinstance(value, str) or len(value) > 2048 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid base64url value")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def registration_options(*, user_id: bytes, user_name: str, user_display_name: str,
                          exclude_credentials: list[bytes]) -> tuple[dict, bytes]:
    lib = _library()
    descriptors = [lib["PublicKeyCredentialDescriptor"](id=item) for item in exclude_credentials]
    options = lib["generate_registration_options"](
        rp_id=settings.webauthn_rp_id,
        rp_name=settings.webauthn_rp_name,
        user_id=user_id,
        user_name=user_name,
        user_display_name=user_display_name,
        exclude_credentials=descriptors,
        authenticator_selection=lib["AuthenticatorSelectionCriteria"](
            resident_key=lib["ResidentKeyRequirement"].PREFERRED,
            user_verification=lib["UserVerificationRequirement"].REQUIRED,
        ),
    )
    return json.loads(lib["options_to_json"](options)), options.challenge


def verify_registration(*, credential: dict, challenge: bytes):
    lib = _library()
    return lib["verify_registration_response"](
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=settings.webauthn_rp_id,
        expected_origin=settings.webauthn_origin,
        require_user_verification=True,
    )


def authentication_options(*, credentials: list[tuple[bytes, list[str]]]) -> tuple[dict, bytes]:
    lib = _library()
    descriptors = [lib["PublicKeyCredentialDescriptor"](id=credential_id) for credential_id, _ in credentials]
    options = lib["generate_authentication_options"](
        rp_id=settings.webauthn_rp_id,
        allow_credentials=descriptors,
        user_verification=lib["UserVerificationRequirement"].REQUIRED,
    )
    return json.loads(lib["options_to_json"](options)), options.challenge


def verify_authentication(*, credential: dict, challenge: bytes,
                          credential_public_key: bytes, sign_count: int):
    lib = _library()
    return lib["verify_authentication_response"](
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=settings.webauthn_rp_id,
        expected_origin=settings.webauthn_origin,
        credential_public_key=credential_public_key,
        credential_current_sign_count=sign_count,
        require_user_verification=True,
    )
