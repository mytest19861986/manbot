from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar
import uuid

from psycopg.errors import DeadlockDetected, SerializationFailure

T = TypeVar("T")


class RBACError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class Principal:
    session_id: uuid.UUID
    tenant_id: uuid.UUID
    membership_id: uuid.UUID
    user_id: uuid.UUID
    snapshot_version: int
    live_version: int
    membership_status: str
    user_status: str
    permissions: frozenset[str]


def authorize_request(
    principal: Principal,
    target_tenant_id: uuid.UUID,
    required_permission: str,
) -> None:
    """Enforce tenant isolation (404), active status, permission_version, and RBAC (403) on every request."""
    if principal.tenant_id != target_tenant_id:
        raise RBACError(404, "Not found")
    if principal.membership_status != "ACTIVE" or principal.user_status != "ACTIVE":
        raise RBACError(403, "Account or membership inactive")
    if principal.snapshot_version != principal.live_version:
        raise RBACError(403, "Stale permission_version")
    if required_permission not in principal.permissions:
        raise RBACError(403, "Insufficient permissions")


def check_delegation_subset(
    actor_permissions: frozenset[str],
    target_role_permissions: frozenset[str],
    actor_membership_id: uuid.UUID,
    target_membership_id: uuid.UUID,
) -> None:
    """Enforce permission-subset delegation and prevent indirect self-escalation."""
    if actor_membership_id == target_membership_id and not target_role_permissions.issubset(
        actor_permissions
    ):
        raise RBACError(403, "Self-escalation forbidden")
    if not target_role_permissions.issubset(actor_permissions):
        raise RBACError(403, "Delegation exceeds actor permissions")


def run_with_bounded_retry(fn: Callable[[], T], max_attempts: int = 3) -> T:
    """Execute a DB transaction with bounded retry (max 3 attempts) on serialization/deadlock."""
    for attempt in range(1, max_attempts + 1):
        try:
            return fn()
        except (SerializationFailure, DeadlockDetected):
            if attempt == max_attempts:
                raise
    raise RuntimeError("Unreachable")
