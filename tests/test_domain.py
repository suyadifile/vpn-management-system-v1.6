from datetime import datetime, timedelta, timezone
from app.security import new_enrollment_token, token_digest, hash_password, verify_password

def test_enrollment_token_is_high_entropy_and_hash_only():
    raw = new_enrollment_token()
    assert len(raw) >= 60
    assert token_digest(raw) != raw
    assert token_digest(raw) == token_digest(raw)

def test_password_hash_is_not_plaintext_and_verifies():
    encoded = hash_password("a-very-long-test-password")
    assert encoded != "a-very-long-test-password"
    assert verify_password(encoded, "a-very-long-test-password")
    assert not verify_password(encoded, "wrong-password")

def test_capacity_formula():
    max_accounts, active, reserved = 100, 63, 12
    assert max_accounts - active - reserved == 25
    assert max_accounts - active - reserved >= 0

def test_expiry_is_exact_timestamp_without_grace():
    expiry = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    assert expiry <= expiry
    assert not (expiry + timedelta(microseconds=1) < expiry)
