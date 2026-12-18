from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import os
import urllib.parse


class SecurityValidationError(ValueError):
    """Raised when webhook, SSRF, or credential security validation fails."""


def verify_webhook_signature(
    secret: bytes,
    timestamp_str: str,
    body: bytes,
    signature_hex: str,
    window_seconds: int = 300,
    now: datetime | None = None,
) -> None:
    """Verify constant-time HMAC-SHA256 over timestamp || body within replay window."""
    try:
        ts_val = int(timestamp_str)
    except ValueError as exc:
        raise SecurityValidationError("Invalid webhook timestamp") from exc

    current_ts = int((now or datetime.now(timezone.utc)).timestamp())
    if abs(current_ts - ts_val) > window_seconds:
        raise SecurityValidationError("Webhook timestamp outside replay window")

    payload = timestamp_str.encode("utf-8") + b"." + body
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_hex):
        raise SecurityValidationError("Invalid webhook signature")


def validate_egress_url(url: str) -> str:
    """Enforce https-only egress and block private, loopback, link-local, CGNAT, and metadata IPs."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise SecurityValidationError("Only https URLs with valid hostname are allowed")

    host = parsed.hostname.lower()
    if host in {"localhost", "metadata.google.internal"}:
        raise SecurityValidationError("Blocked internal hostname")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return url

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
        or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None)
    ):
        raise SecurityValidationError("Blocked non-public IP address")
    return url


def encrypt_secret(kek: bytes, plaintext: str, key_version: int = 1) -> tuple[int, bytes]:
    """Authenticated envelope encryption binding key_version into the MAC tag."""
    nonce = os.urandom(16)
    pt_bytes = plaintext.encode("utf-8")
    stream_key = hashlib.sha256(kek + nonce + key_version.to_bytes(4, "big")).digest()
    ct = bytes(b ^ stream_key[i % len(stream_key)] for i, b in enumerate(pt_bytes))
    tag = hmac.new(kek, key_version.to_bytes(4, "big") + nonce + ct, hashlib.sha256).digest()
    return key_version, nonce + tag + ct


def decrypt_secret(kek: bytes, key_version: int, blob: bytes) -> str:
    """Verify MAC tag (with key_version) and decrypt secret."""
    if len(blob) < 48:
        raise SecurityValidationError("Malformed ciphertext")
    nonce, tag, ct = blob[:16], blob[16:48], blob[48:]
    expected_tag = hmac.new(
        kek, key_version.to_bytes(4, "big") + nonce + ct, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise SecurityValidationError("Ciphertext authentication failed")
    stream_key = hashlib.sha256(kek + nonce + key_version.to_bytes(4, "big")).digest()
    pt_bytes = bytes(b ^ stream_key[i % len(stream_key)] for i, b in enumerate(ct))
    return pt_bytes.decode("utf-8")
