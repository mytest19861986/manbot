from datetime import datetime, timezone
import hashlib
import hmac
import pytest

from manbot.core.security import (
    SecurityValidationError,
    decrypt_secret,
    encrypt_secret,
    validate_egress_url,
    verify_webhook_signature,
)


def test_webhook_signature_and_replay_window():
    secret = b"whsec_test_key"
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    ts = str(int(now.timestamp()))
    body = b'{"event":"message"}'
    sig = hmac.new(secret, ts.encode("utf-8") + b"." + body, hashlib.sha256).hexdigest()

    verify_webhook_signature(secret, ts, body, sig, window_seconds=300, now=now)

    with pytest.raises(SecurityValidationError):
        verify_webhook_signature(secret, str(int(now.timestamp()) - 301), body, sig, now=now)

    with pytest.raises(SecurityValidationError):
        verify_webhook_signature(secret, ts, body, "0" * 64, now=now)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.telegram.org/bot",
        "https://localhost/hook",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/internal",
        "https://[::ffff:127.0.0.1]/hook",
    ],
)
def test_ssrf_egress_blocks_unsafe_urls(bad_url: str):
    with pytest.raises(SecurityValidationError):
        validate_egress_url(bad_url)


def test_ssrf_egress_allows_https_public():
    assert validate_egress_url("https://api.telegram.org/bot123") == "https://api.telegram.org/bot123"


def test_envelope_encryption_roundtrip_and_tamper():
    kek = b"k" * 32
    ver, blob = encrypt_secret(kek, "bot-token-secret", key_version=2)
    assert ver == 2
    assert decrypt_secret(kek, ver, blob) == "bot-token-secret"

    with pytest.raises(SecurityValidationError):
        decrypt_secret(kek, 1, blob)  # wrong key_version
    with pytest.raises(SecurityValidationError):
        decrypt_secret(kek, 2, blob[:-1] + bytes([blob[-1] ^ 0xFF]))  # tampered
