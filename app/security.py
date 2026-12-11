import base64, hashlib, hmac, secrets, struct, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from datetime import datetime, timedelta, timezone
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from app.config import settings

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

def hash_password(password: str) -> str:
    return _hasher.hash(password)

def verify_password(encoded: str, password: str) -> bool:
    try:
        return _hasher.verify(encoded, password)
    except (VerifyMismatchError, VerificationError):
        return False

def issue_access_token(user_id: int, role: str, jti: str,
                       expires_at: datetime) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "role": role, "jti": jti,
               "iss": settings.jwt_issuer, "iat": now, "exp": expires_at}
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")

def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], issuer=settings.jwt_issuer)

def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)

def new_enrollment_token() -> str:
    return secrets.token_urlsafe(48)

def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _mfa_key() -> bytes:
    try:
        key = base64.urlsafe_b64decode(settings.mfa_encryption_key.encode("ascii"))
    except Exception as exc:
        raise RuntimeError("MFA_ENCRYPTION_KEY must be URL-safe base64") from exc
    if len(key) != 32:
        raise RuntimeError("MFA_ENCRYPTION_KEY must decode to exactly 32 bytes")
    return key

def encrypt_mfa_secret(secret: str) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(_mfa_key()).encrypt(nonce, secret.encode("ascii"), b"vpn-management:mfa:totp:v1")

def decrypt_mfa_secret(ciphertext: bytes) -> str:
    if len(ciphertext) < 29:
        raise ValueError("Invalid encrypted MFA secret")
    nonce, body = ciphertext[:12], ciphertext[12:]
    return AESGCM(_mfa_key()).decrypt(nonce, body, b"vpn-management:mfa:totp:v1").decode("ascii")

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

def totp_counter(secret: str, timestamp: float | None = None, period: int = 30) -> int:
    return int((time.time() if timestamp is None else timestamp) // period)

def totp_code(secret: str, counter: int) -> str:
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"

def verify_totp(secret: str, code: str, now: float | None = None, window: int = 1) -> int | None:
    counter = totp_counter(secret, now)
    for candidate in range(counter - window, counter + window + 1):
        if candidate >= 0 and hmac.compare_digest(totp_code(secret, candidate), code):
            return candidate
    return None

def new_recovery_code() -> str:
    raw = secrets.token_hex(8).upper()
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:]}"


def login_bucket_digest(kind: str, value: str) -> str:
    """Keyed digest so email/IP identifiers are not stored in the throttle table."""
    material = f"vpn-login-throttle:v1:{kind}:{value.strip().lower()}".encode("utf-8")
    return hmac.new(settings.jwt_secret.encode("utf-8"), material, hashlib.sha256).hexdigest()
