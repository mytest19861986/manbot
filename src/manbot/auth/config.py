from dataclasses import dataclass
import os


class AuthConfigError(RuntimeError):
    """Raised when required authentication TTL configuration is missing or invalid."""


@dataclass(frozen=True)
class AuthTTLConfig:
    idle_timeout_seconds: int
    absolute_ttl_seconds: int


def _parse_positive_int(name: str) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        raise AuthConfigError(f"Missing required auth config: {name} (fail-closed)")
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise AuthConfigError(f"Invalid integer for {name}: {raw!r} (fail-closed)") from exc
    if value <= 0:
        raise AuthConfigError(f"Non-positive value for {name}: {value} (fail-closed)")
    return value


def load_auth_ttl_config() -> AuthTTLConfig:
    """Load and validate session TTLs from environment; fail closed if unset or invalid."""
    return AuthTTLConfig(
        idle_timeout_seconds=_parse_positive_int("AUTH_IDLE_TIMEOUT_SECONDS"),
        absolute_ttl_seconds=_parse_positive_int("AUTH_ABSOLUTE_TTL_SECONDS"),
    )
