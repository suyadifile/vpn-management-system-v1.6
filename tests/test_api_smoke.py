from fastapi.testclient import TestClient
from app.main import app
from app.db import Base, engine

def test_first_run_and_single_use_node_enrollment():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)

    assert client.get("/health/live").status_code == 200
    assert client.get("/v1/setup/status").json()["initialized"] is False

    response = client.post("/v1/setup/first-admin", json={
        "email": "owner@example.com",
        "password": "CorrectHorseBatteryStaple-2026",
    })
    assert response.status_code == 200
    # A second independent session is established before MFA is enabled.
    second_login = client.post("/v1/auth/login", json={
        "email": "owner@example.com", "password": "CorrectHorseBatteryStaple-2026",
    })
    assert second_login.status_code == 200
    second_auth = {"Authorization": f"Bearer {second_login.json()['access_token']}"}
    auth = {"Authorization": f"Bearer {response.json()['access_token']}"}
    from app.security import totp_counter, totp_code
    mfa_setup = client.post('/v1/auth/mfa/totp/setup', headers=auth).json()
    mfa_counter = totp_counter(mfa_setup['secret'])
    assert client.post('/v1/auth/mfa/totp/confirm', headers=auth,
                       json={'code': totp_code(mfa_setup['secret'], mfa_counter)}).status_code == 200
    no_stepup = client.post('/v1/nodes', headers=auth, json={
        "label": "Node Lab", "provider": "Lab", "region": "test",
        "endpoint": "192.0.2.10", "os_arch": "ubuntu-amd64", "max_accounts": 20,
    })
    assert no_stepup.status_code == 403
    stepup = client.post('/v1/auth/mfa/verify', headers=auth,
                         json={'code': totp_code(mfa_setup['secret'], mfa_counter + 1)}).json()['step_up_token']
    auth['X-MFA-Step-Up'] = stepup

    node = client.post("/v1/nodes", headers=auth, json={
        "label": "Node Lab", "provider": "Lab", "region": "test",
        "endpoint": "192.0.2.10", "os_arch": "ubuntu-amd64", "max_accounts": 20,
    })
    assert node.status_code == 200
    node_id = node.json()["id"]

    issued = client.post(f"/v1/nodes/{node_id}/enrollment-token", headers=auth)
    assert issued.status_code == 200
    raw_token = issued.json()["token"]

    consumed = client.post("/v1/enrollment/consume", json={"token": raw_token})
    assert consumed.status_code == 200
    assert consumed.json()["state"] == "PENDING_VERIFICATION"

    replay = client.post("/v1/enrollment/consume", json={"token": raw_token})
    assert replay.status_code == 401

    second_bootstrap = client.post("/v1/setup/first-admin", json={
        "email": "other@example.com",
        "password": "CorrectHorseBatteryStaple-2026",
    })
    assert second_bootstrap.status_code == 409

    logged_out = client.post("/v1/auth/logout", headers=auth)
    assert logged_out.status_code == 200
    assert logged_out.json()["revoked"] is True
    assert client.get("/v1/nodes", headers=auth).status_code == 401
    # Revoking one session must not invalidate a different active login session.
    assert client.get("/v1/nodes", headers=second_auth).status_code == 200
    assert client.post("/v1/auth/logout", headers=second_auth).status_code == 200
    assert client.get("/v1/nodes", headers=second_auth).status_code == 401


def test_normalized_role_revocation_and_account_disable_take_effect_immediately():
    from sqlalchemy import select
    from app.db import SessionLocal
    from app.models import User, UserRole, RoleRecord

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    response = client.post("/v1/setup/first-admin", json={
        "email": "rbac-owner@example.com",
        "password": "CorrectHorseBatteryStaple-2026",
    })
    assert response.status_code == 200
    headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
    assert client.get("/v1/nodes", headers=headers).status_code == 200

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == "rbac-owner@example.com"))
        role = db.scalar(select(RoleRecord).where(RoleRecord.code == "SUPER_ADMIN"))
        assignment = db.get(UserRole, (user.uuid_id, role.id))
        assert assignment is not None
        db.delete(assignment)
        db.commit()

    assert client.get("/v1/nodes", headers=headers).status_code == 403

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == "rbac-owner@example.com"))
        user.status = "DISABLED"
        db.commit()

    assert client.get("/v1/nodes", headers=headers).status_code == 401


def test_refresh_rotation_reuse_revokes_entire_session_family():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    created = client.post('/v1/setup/first-admin', json={
        'email': 'rotate@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert created.status_code == 200
    first = created.json()
    assert first.get('refresh_token')

    rotated = client.post('/v1/auth/refresh', json={'refresh_token': first['refresh_token']})
    assert rotated.status_code == 200
    second = rotated.json()
    assert second['refresh_token'] != first['refresh_token']

    # Reusing the old token is detected and revokes the family, including the new token.
    replay = client.post('/v1/auth/refresh', json={'refresh_token': first['refresh_token']})
    assert replay.status_code == 401
    after_replay = client.post('/v1/auth/refresh', json={'refresh_token': second['refresh_token']})
    assert after_replay.status_code == 401
    assert client.get('/v1/nodes', headers={'Authorization': f"Bearer {second['access_token']}"}).status_code == 401


def test_logout_all_revokes_every_active_login_session():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    one = client.post('/v1/setup/first-admin', json={
        'email': 'logoutall@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    }).json()
    two = client.post('/v1/auth/login', json={
        'email': 'logoutall@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    }).json()
    response = client.post('/v1/auth/logout-all', headers={'Authorization': f"Bearer {one['access_token']}"})
    assert response.status_code == 200
    assert response.json()['revoked_sessions'] == 2
    for token in (one['access_token'], two['access_token']):
        assert client.get('/v1/nodes', headers={'Authorization': f'Bearer {token}'}).status_code == 401
    for token in (one['refresh_token'], two['refresh_token']):
        assert client.post('/v1/auth/refresh', json={'refresh_token': token}).status_code == 401


def test_totp_enrollment_step_up_and_recovery_code_single_use():
    from app.security import totp_counter, totp_code
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    created = client.post('/v1/setup/first-admin', json={
        'email': 'mfa-owner@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert created.status_code == 200
    access = created.json()['access_token']
    headers = {'Authorization': f'Bearer {access}'}

    setup = client.post('/v1/auth/mfa/totp/setup', headers=headers)
    assert setup.status_code == 200
    secret = setup.json()['secret']
    code = totp_code(secret, totp_counter(secret))
    confirmed = client.post('/v1/auth/mfa/totp/confirm', headers=headers, json={'code': code})
    assert confirmed.status_code == 200
    assert confirmed.json()['enabled'] is True
    recovery = confirmed.json()['recovery_codes'][0]

    verified = client.post('/v1/auth/mfa/verify', headers=headers, json={'code': recovery})
    assert verified.status_code == 200
    stepup = verified.json()['step_up_token']
    assert verified.json()['method'] == 'RECOVERY_CODE'

    # The same recovery code is one-time only.
    replay = client.post('/v1/auth/mfa/verify', headers=headers, json={'code': recovery})
    assert replay.status_code == 401

    # Step-up credential is separate from the ordinary access bearer.
    from app.dependencies import require_mfa_step_up
    from fastapi import Depends
    from app.main import app as api

    @api.get('/_test/mfa-protected')
    def _test_mfa_protected(user=Depends(require_mfa_step_up)):
        return {'ok': True}

    assert client.get('/_test/mfa-protected', headers=headers).status_code == 403
    assert client.get('/_test/mfa-protected', headers={**headers, 'X-MFA-Step-Up': stepup}).status_code == 200


def test_totp_rejects_replayed_time_step():
    from app.security import totp_counter, totp_code
    from app.db import SessionLocal
    from app.models import User, MfaFactor
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    created = client.post('/v1/setup/first-admin', json={
        'email': 'mfa-replay@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    }).json()
    headers = {'Authorization': f"Bearer {created['access_token']}"}
    setup = client.post('/v1/auth/mfa/totp/setup', headers=headers).json()
    counter = totp_counter(setup['secret'])
    setup_code = totp_code(setup['secret'], counter)
    assert client.post('/v1/auth/mfa/totp/confirm', headers=headers, json={'code': setup_code}).status_code == 200
    code = totp_code(setup['secret'], counter + 1)
    assert client.post('/v1/auth/mfa/verify', headers=headers, json={'code': code}).status_code == 200
    assert client.post('/v1/auth/mfa/verify', headers=headers, json={'code': code}).status_code == 401


def test_login_requires_mfa_after_totp_is_activated_and_challenge_is_one_time():
    from app.security import totp_counter, totp_code
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    bootstrap = client.post('/v1/setup/first-admin', json={
        'email': 'mfa-login@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    }).json()
    headers = {'Authorization': f"Bearer {bootstrap['access_token']}"}
    setup = client.post('/v1/auth/mfa/totp/setup', headers=headers).json()
    counter = totp_counter(setup['secret'])
    setup_code = totp_code(setup['secret'], counter)
    assert client.post('/v1/auth/mfa/totp/confirm', headers=headers, json={'code': setup_code}).status_code == 200

    login = client.post('/v1/auth/login', json={
        'email': 'mfa-login@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert login.status_code == 200
    assert login.json()['mfa_required'] is True
    assert login.json()['access_token'] is None
    challenge = login.json()['challenge_token']

    # A fresh TOTP time-step is required after setup confirmation.
    mfa_code = totp_code(setup['secret'], counter + 1)
    completed = client.post('/v1/auth/mfa/login/verify', json={
        'challenge_token': challenge, 'code': mfa_code,
    })
    assert completed.status_code == 200
    assert completed.json()['access_token']
    replay = client.post('/v1/auth/mfa/login/verify', json={
        'challenge_token': challenge, 'code': mfa_code,
    })
    assert replay.status_code == 401


def _create_active_totp(client, email):
    from app.security import totp_counter, totp_code
    bootstrap = client.post('/v1/setup/first-admin', json={
        'email': email, 'password': 'CorrectHorseBatteryStaple-2026',
    }).json()
    headers = {'Authorization': f"Bearer {bootstrap['access_token']}"}
    setup = client.post('/v1/auth/mfa/totp/setup', headers=headers).json()
    counter = totp_counter(setup['secret'])
    code = totp_code(setup['secret'], counter)
    confirmed = client.post('/v1/auth/mfa/totp/confirm', headers=headers, json={'code': code})
    assert confirmed.status_code == 200
    return bootstrap, headers, setup, confirmed.json()['recovery_codes']


def test_mfa_failed_attempts_trigger_persistent_lockout():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    _, headers, _, _ = _create_active_totp(client, 'mfa-lock@example.com')
    for _ in range(5):
        response = client.post('/v1/auth/mfa/verify', headers=headers, json={'code': 'not-a-valid-code'})
        assert response.status_code == 401
    locked = client.post('/v1/auth/mfa/verify', headers=headers, json={'code': 'not-a-valid-code'})
    assert locked.status_code == 423


def test_recovery_code_regeneration_invalidates_previous_codes():
    from app.security import totp_counter, totp_code
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    bootstrap, headers, setup, old_codes = _create_active_totp(client, 'mfa-regenerate@example.com')
    fresh_code = totp_code(setup['secret'], totp_counter(setup['secret']) + 1)
    regenerated = client.post('/v1/auth/mfa/recovery-codes/regenerate', headers=headers, json={
        'password': 'CorrectHorseBatteryStaple-2026', 'code': fresh_code,
    })
    assert regenerated.status_code == 200
    new_codes = regenerated.json()['recovery_codes']
    assert len(new_codes) == 10
    assert client.post('/v1/auth/mfa/verify', headers=headers, json={'code': old_codes[0]}).status_code == 401
    assert client.post('/v1/auth/mfa/verify', headers=headers, json={'code': new_codes[0]}).status_code == 200


def test_disabling_totp_requires_password_and_fresh_code_and_revokes_sessions():
    from app.security import totp_counter, totp_code
    from app.db import SessionLocal
    from app.models import MfaFactor
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    bootstrap, headers, setup, _ = _create_active_totp(client, 'mfa-disable@example.com')
    bad = client.post('/v1/auth/mfa/totp/disable', headers=headers, json={
        'password': 'wrong-password', 'code': totp_code(setup['secret'], totp_counter(setup['secret']) + 1),
    })
    assert bad.status_code == 401
    good_code = totp_code(setup['secret'], totp_counter(setup['secret']) + 1)
    disabled = client.post('/v1/auth/mfa/totp/disable', headers=headers, json={
        'password': 'CorrectHorseBatteryStaple-2026', 'code': good_code,
    })
    assert disabled.status_code == 200
    assert disabled.json()['disabled'] is True
    assert disabled.json()['revoked_sessions'] >= 1
    assert client.get('/v1/nodes', headers=headers).status_code == 401
    with SessionLocal() as db:
        factor = db.query(MfaFactor).filter(MfaFactor.user_id.is_not(None)).one()
        assert factor.status == 'DISABLED'


def test_password_login_throttle_blocks_repeated_failures_and_resets_after_success(monkeypatch):
    from app.config import settings
    from app.db import SessionLocal
    from app.models import LoginThrottleBucket
    from sqlalchemy import select
    from datetime import datetime, timedelta, timezone

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(settings, "login_max_failed_attempts", 2)
    monkeypatch.setattr(settings, "login_window_minutes", 15)
    monkeypatch.setattr(settings, "login_block_minutes", 15)
    client = TestClient(app)
    created = client.post('/v1/setup/first-admin', json={
        'email': 'throttle@example.com', 'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert created.status_code == 200

    for _ in range(2):
        failed = client.post('/v1/auth/login', json={
            'email': 'throttle@example.com', 'password': 'wrong-password',
        })
        assert failed.status_code == 401
    blocked = client.post('/v1/auth/login', json={
        'email': 'throttle@example.com', 'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert blocked.status_code == 429
    assert blocked.headers.get('Retry-After') == '900'

    # Simulate expiry of the configured block; a successful login clears both buckets.
    with SessionLocal() as db:
        rows = db.scalars(select(LoginThrottleBucket)).all()
        assert len(rows) >= 1
        for row in rows:
            row.blocked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
            row.failed_attempts = 0
        db.commit()
    recovered = client.post('/v1/auth/login', json={
        'email': 'throttle@example.com', 'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert recovered.status_code == 200
    with SessionLocal() as db:
        assert all(row.failed_attempts == 0 and row.blocked_until is None
                   for row in db.scalars(select(LoginThrottleBucket)).all())


def test_webauthn_registration_and_mfa_login_orchestration_with_mocked_verifier(monkeypatch):
    """Tests API orchestration only; cryptographic WebAuthn verification is delegated to py_webauthn."""
    from types import SimpleNamespace
    import app.webauthn_service as service
    from app.db import Base, engine
    from app.webauthn_service import b64url_encode

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    client = TestClient(app)
    created = client.post('/v1/setup/first-admin', json={
        'email': 'passkey-flow@example.com',
        'password': 'CorrectHorseBatteryStaple-2026',
    })
    assert created.status_code == 200
    access = created.json()['access_token']
    headers = {'Authorization': f'Bearer {access}'}

    monkeypatch.setattr(service, 'registration_options', lambda **kwargs: ({'challenge': 'fake'}, b'registration-challenge'))
    registration = client.post('/v1/auth/mfa/webauthn/register/options', headers=headers, json={
        'password': 'CorrectHorseBatteryStaple-2026', 'label': 'Laptop passkey'
    })
    assert registration.status_code == 200

    credential_id = b'credential-id-for-test-0001'
    monkeypatch.setattr(service, 'verify_registration', lambda **kwargs: SimpleNamespace(
        credential_id=credential_id, credential_public_key=b'public-key-test', sign_count=0,
        credential_device_type=SimpleNamespace(value='single_device'), credential_backed_up=False))
    registered = client.post('/v1/auth/mfa/webauthn/register/verify', headers=headers, json={
        'challenge_id': registration.json()['challenge_id'],
        'credential': {'id': b64url_encode(credential_id), 'rawId': b64url_encode(credential_id),
                       'response': {'transports': ['internal']}, 'type': 'public-key'}
    })
    assert registered.status_code == 200
    assert registered.json()['registered'] is True

    login = client.post('/v1/auth/login', json={
        'email': 'passkey-flow@example.com', 'password': 'CorrectHorseBatteryStaple-2026'
    })
    assert login.status_code == 200 and login.json()['mfa_required'] is True
    challenge_token = login.json()['challenge_token']
    monkeypatch.setattr(service, 'authentication_options', lambda **kwargs: ({'challenge': 'fake-auth'}, b'login-challenge'))
    options = client.post('/v1/auth/mfa/webauthn/login/options', json={'challenge_token': challenge_token})
    assert options.status_code == 200
    # A valid passkey challenge cannot be transplanted into another password-login ceremony.
    second_password_login = client.post('/v1/auth/login', json={
        'email': 'passkey-flow@example.com', 'password': 'CorrectHorseBatteryStaple-2026'
    })
    assert second_password_login.status_code == 200 and second_password_login.json()['mfa_required'] is True
    swapped = client.post('/v1/auth/mfa/webauthn/login/verify', json={
        'challenge_token': second_password_login.json()['challenge_token'],
        'challenge_id': options.json()['challenge_id'],
        'credential': {'id': b64url_encode(credential_id), 'rawId': b64url_encode(credential_id),
                       'response': {'authenticatorData': 'fake'}, 'type': 'public-key'}
    })
    assert swapped.status_code == 401
    monkeypatch.setattr(service, 'verify_authentication', lambda **kwargs: SimpleNamespace(
        credential_id=credential_id, new_sign_count=1))
    verified = client.post('/v1/auth/mfa/webauthn/login/verify', json={
        'challenge_token': challenge_token,
        'challenge_id': options.json()['challenge_id'],
        'credential': {'id': b64url_encode(credential_id), 'rawId': b64url_encode(credential_id),
                       'response': {'authenticatorData': 'fake'}, 'type': 'public-key'}
    })
    assert verified.status_code == 200
    assert verified.json()['access_token']
    replay = client.post('/v1/auth/mfa/webauthn/login/verify', json={
        'challenge_token': challenge_token,
        'challenge_id': options.json()['challenge_id'],
        'credential': {'id': b64url_encode(credential_id), 'rawId': b64url_encode(credential_id),
                       'response': {'authenticatorData': 'fake'}, 'type': 'public-key'}
    })
    assert replay.status_code == 401

    # Passkey assertions also create a short-lived, session-bound step-up proof.
    passkey_login_headers = {'Authorization': f"Bearer {verified.json()['access_token']}"}
    monkeypatch.setattr(service, 'authentication_options', lambda **kwargs: ({'challenge': 'step-up'}, b'step-up-challenge'))
    step_options = client.post('/v1/auth/mfa/webauthn/step-up/options', headers=passkey_login_headers)
    assert step_options.status_code == 200
    # A different session for the same user cannot consume the challenge.
    wrong_session = client.post('/v1/auth/mfa/webauthn/step-up/verify', headers=headers, json={
        'challenge_id': step_options.json()['challenge_id'],
        'credential': {'id': b64url_encode(credential_id), 'rawId': b64url_encode(credential_id),
                       'response': {'authenticatorData': 'fake'}, 'type': 'public-key'}
    })
    assert wrong_session.status_code == 401
    step_verified = client.post('/v1/auth/mfa/webauthn/step-up/verify', headers=passkey_login_headers, json={
        'challenge_id': step_options.json()['challenge_id'],
        'credential': {'id': b64url_encode(credential_id), 'rawId': b64url_encode(credential_id),
                       'response': {'authenticatorData': 'fake'}, 'type': 'public-key'}
    })
    assert step_verified.status_code == 200
    assert step_verified.json()['method'] == 'WEBAUTHN'
