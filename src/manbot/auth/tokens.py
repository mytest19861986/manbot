import base64
import hashlib
import hmac
import secrets


class TokenFormatError(ValueError):
    """Raised when a bearer token is malformed or not 256-bit canonical base64url."""


def generate_opaque_token() -> tuple[str, bytes]:
    """Generate a 256-bit opaque token and its 32-byte SHA-256 digest."""
    raw = secrets.token_bytes(32)
    token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(raw).digest()
    return token, digest


def parse_and_hash_bearer_token(token: str) -> bytes:
    """Decode a canonical base64url 256-bit token and return its 32-byte SHA-256 digest."""
    if not token or "=" in token:
        raise TokenFormatError("Non-canonical bearer token")
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise TokenFormatError("Invalid base64url bearer token") from exc
    if len(raw) != 32:
        raise TokenFormatError("Bearer token must decode to exactly 32 bytes (256 bits)")
    return hashlib.sha256(raw).digest()


def constant_time_digest_eq(a: bytes, b: bytes) -> bool:
    """Compare two 32-byte digests in constant time."""
    return hmac.compare_digest(a, b)
