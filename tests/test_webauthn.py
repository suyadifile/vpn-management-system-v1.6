import base64
import pytest

from app.config import Settings
from app.webauthn_service import b64url_decode, b64url_encode


def test_base64url_credential_identifier_roundtrip_and_strict_validation():
    raw = b"credential-id-test-123"
    encoded = b64url_encode(raw)
    assert b64url_decode(encoded) == raw
    with pytest.raises(ValueError):
        b64url_decode("bad value!")


def test_production_webauthn_origin_must_be_https_and_within_rp_id():
    key = base64.urlsafe_b64encode(b"k" * 32).decode()
    common = {
        "app_env": "production",
        "database_url": "postgresql+psycopg://app:secret@db.example.com/app",
        "jwt_secret": "a-strong-production-jwt-secret-with-more-than-32-characters",
        "mfa_encryption_key": key,
        "webauthn_rp_id": "example.com",
        "webauthn_rp_name": "Example Admin",
    }
    valid = Settings(**common, webauthn_origin="https://admin.example.com")
    assert valid.webauthn_rp_id == "example.com"
    with pytest.raises(ValueError):
        Settings(**common, webauthn_origin="http://admin.example.com")
    with pytest.raises(ValueError):
        Settings(**common, webauthn_origin="https://attacker.invalid")
    with pytest.raises(ValueError):
        Settings(**common, webauthn_origin="https://admin.example.com/path")
    with pytest.raises(ValueError):
        Settings(**{**common, "webauthn_rp_id": "localhost"}, webauthn_origin="https://localhost")
    with pytest.raises(ValueError):
        Settings(**common, webauthn_origin="https://admin.example.com", webauthn_challenge_ttl_seconds=10)


def test_webauthn_library_missing_fails_closed_when_not_installed():
    import importlib.util
    if importlib.util.find_spec("webauthn") is not None:
        pytest.skip("The pinned WebAuthn library is installed; integration tests cover its adapter")
    from app.webauthn_service import registration_options
    # The API must fail closed rather than silently downgrade to TOTP/password.
    with pytest.raises(RuntimeError, match="not installed"):
        registration_options(user_id=b"user", user_name="user@example.com",
                             user_display_name="User", exclude_credentials=[])


def test_pinned_webauthn_library_generates_registration_and_authentication_options():
    pytest.importorskip("webauthn")
    from app.webauthn_service import registration_options, authentication_options
    registration, registration_challenge = registration_options(
        user_id=b"test-user-id-123456", user_name="test@example.com",
        user_display_name="Test User", exclude_credentials=[])
    assert registration_challenge
    assert registration["rp"]["id"] == "localhost"
    assert registration["user"]["name"] == "test@example.com"
    authentication, authentication_challenge = authentication_options(
        credentials=[(b"test-credential-id", ["internal"])])
    assert authentication_challenge
    assert authentication["rpId"] == "localhost"
    assert authentication["allowCredentials"][0]["id"]


def test_web_authn_routes_fail_closed_when_dependency_is_unavailable():
    import importlib.util
    if importlib.util.find_spec("webauthn") is not None:
        pytest.skip("The pinned WebAuthn package is installed")
    from fastapi.testclient import TestClient
    from app.db import Base, engine
    from app.main import app
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    created = client.post("/v1/setup/first-admin", json={
        "email": "webauthn-unavailable@example.com",
        "password": "CorrectHorseBatteryStaple-2026",
    })
    headers = {"Authorization": f"Bearer {created.json()['access_token']}"}
    response = client.post("/v1/auth/mfa/webauthn/register/options", headers=headers, json={
        "password": "CorrectHorseBatteryStaple-2026", "label": "Test key"
    })
    assert response.status_code == 503
