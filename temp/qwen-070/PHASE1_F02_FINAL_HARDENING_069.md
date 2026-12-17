# MANBOT — PHASE 1 P1-F02 FINAL HARDENING (069)

- **Mission:** `MANBOT-PHASE1-F02-FINAL-HARDENING-069`
- **Date:** `2026-12-17`
- **Status:** `P1-F02 FINAL HARDENING COMPLETE` (Pending Qwen Review & Commander Final Acceptance)

## 1. Remediations Applied (`D:\test\manbot\04_SOURCE`)
- **`alembic/versions/0001_rls_baseline.py`:** Removed `DO $$` secret block; used bind parameter for `pg_roles` check and `psycopg.sql.Identifier` / `psycopg.sql.Literal` for `CREATE ROLE` and `GRANT` statements.
- **`alembic/versions/0003_role_membership_and_ownership_audit.py`:** Added fail-closed checks for `pg_auth_members` (no direct/indirect membership), `pg_class` ownership, and `REVOKE ALL ON tenants, workspaces FROM PUBLIC`.
- **`tests/integration/test_rls_isolation.py`:** Restored & expanded all 5 tests (`test_missing_context_fails_closed`, `test_tenants_rls_and_mutations_denied_42501`, `test_workspaces_positive_crud_and_cross_tenant_denied`, `test_pool_reuse_commit_and_rollback_pg_backend_pid`, `test_role_membership_and_set_role_denied`).

## 2. Verification Results (`Exit Code 0`)
- **Existing DB (`manbot`):** `alembic upgrade head` (`0003_role_membership_audit`, `EXISTING_ALEMBIC_EXIT=0`); `pytest -v` -> **`5 passed, 0 failed, 0 skipped`** in `0.76s` (`EXISTING_PYTEST_EXIT=0`).
- **Fresh Isolated Bootstrap (`manbot_special_test` + uppercase `ManBot_Test_App` + special-char password `'`, `\`, `$$`, `:`):** `SPECIAL_ALEMBIC_EXIT=0`; `pytest -v` -> **`5 passed, 0 failed, 0 skipped`** in `0.70s` (`SPECIAL_PYTEST_EXIT=0`). Cleanly dropped.
- **Unsafe Role Membership Rejection (`manbot_unsafe_app` in `manbot_admin`):** `alembic upgrade head` failed closed (`UNSAFE_ALEMBIC_EXIT=1`: `RuntimeError: Forbidden role membership`). Cleanly dropped.
