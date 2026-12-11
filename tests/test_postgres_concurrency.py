"""PostgreSQL-only concurrency tests. Run with DATABASE_URL pointing at a disposable DB."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select, text
from fastapi.testclient import TestClient

from app.db import Base, engine
from app.main import app

pytestmark = pytest.mark.skipif(
    engine.dialect.name != "postgresql",
    reason="requires PostgreSQL; SQLite cannot validate row-lock/advisory-lock semantics",
)


def _reset_database():
    """Clear the disposable integration DB without bypassing Alembic migrations."""
    if engine.dialect.name == "postgresql":
        preparer = engine.dialect.identifier_preparer
        tables = ", ".join(preparer.quote(name) for name in sorted(Base.metadata.tables))
        with engine.begin() as connection:
            connection.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))
    else:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)


def _create_totp_admin(client: TestClient, email: str):
    from app.security import totp_counter, totp_code
    created = client.post("/v1/setup/first-admin", json={
        "email": email,
        "password": "CorrectHorseBatteryStaple-2026",
    })
    assert created.status_code == 200
    headers = {"Authorization": f"Bearer {created.json()['access_token']}"}
    setup = client.post("/v1/auth/mfa/totp/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    counter = totp_counter(secret)
    confirmed = client.post("/v1/auth/mfa/totp/confirm", headers=headers,
                            json={"code": totp_code(secret, counter)})
    assert confirmed.status_code == 200
    return headers, secret, counter, confirmed.json()["recovery_codes"]


def test_concurrent_first_admin_bootstrap_is_serialized_by_advisory_lock():
    _reset_database()
    barrier = Barrier(2)

    def attempt(email: str):
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            return client.post("/v1/setup/first-admin", json={
                "email": email,
                "password": "CorrectHorseBatteryStaple-2026",
            }).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ["owner-a@example.com", "owner-b@example.com"]))

    assert sorted(results) == [200, 409]


def test_concurrent_refresh_reuse_revokes_token_family():
    _reset_database()
    with TestClient(app) as client:
        created = client.post("/v1/setup/first-admin", json={
            "email": "pg-refresh-race@example.com",
            "password": "CorrectHorseBatteryStaple-2026",
        })
        assert created.status_code == 200
        original_refresh = created.json()["refresh_token"]

    barrier = Barrier(2)

    def refresh_once():
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            response = client.post("/v1/auth/refresh", json={"refresh_token": original_refresh})
            return response.status_code, response.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: refresh_once(), range(2)))

    # Exactly one rotation can win. The losing reuse attempt revokes the family,
    # so even the winner's newly issued refresh token must no longer work.
    assert sorted(status for status, _ in results) == [200, 401]
    winner = next(body for status, body in results if status == 200)
    with TestClient(app) as client:
        after_race = client.post("/v1/auth/refresh", json={
            "refresh_token": winner["refresh_token"],
        })
    assert after_race.status_code == 401


def test_concurrent_totp_code_replay_is_rejected():
    _reset_database()
    with TestClient(app) as client:
        headers, secret, counter, _ = _create_totp_admin(client, "pg-totp-race@example.com")
    from app.security import totp_code
    code = totp_code(secret, counter + 1)
    barrier = Barrier(2)

    def verify_once():
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            response = client.post("/v1/auth/mfa/verify", headers=headers, json={"code": code})
            return response.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: verify_once(), range(2)))
    assert sorted(results) == [200, 401]


def test_concurrent_recovery_code_consumption_is_single_use():
    _reset_database()
    with TestClient(app) as client:
        headers, _, _, recovery_codes = _create_totp_admin(client, "pg-recovery-race@example.com")
    recovery_code = recovery_codes[0]
    barrier = Barrier(2)

    def verify_once():
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            response = client.post("/v1/auth/mfa/verify", headers=headers,
                                  json={"code": recovery_code})
            return response.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: verify_once(), range(2)))
    assert sorted(results) == [200, 401]


def test_concurrent_login_failures_are_counted_without_lost_updates():
    _reset_database()
    barrier = Barrier(6)

    def fail_login(_):
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            response = client.post("/v1/auth/login", json={
                "email": "unknown-concurrent@example.com",
                "password": "DefinitelyWrongPassword-2026",
            })
            return response.status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(fail_login, range(6)))
    assert results == [401] * 6

    from app.db import SessionLocal
    from app.models import LoginThrottleBucket
    from app.main import _login_bucket_keys
    with SessionLocal() as db:
        keys = _login_bucket_keys("unknown-concurrent@example.com", "testclient")
        rows = db.scalars(select(LoginThrottleBucket).where(LoginThrottleBucket.bucket_key.in_(keys))).all()
        assert len(rows) == len(keys)
        assert all(row.failed_attempts == 6 for row in rows)
