import uuid
from fastapi import APIRouter, Depends, FastAPI, HTTPException

from manbot.api.deps import get_current_session
from manbot.auth.rbac import Principal, RBACError, authorize_request
from manbot.auth.service import AuthService, InMemorySessionStore, SessionRecord


def create_app(auth_service: AuthService | None = None) -> FastAPI:
    app = FastAPI(title="ManBot API", docs_url=None, redoc_url=None)
    app.state.auth_service = auth_service or AuthService(InMemorySessionStore())
    app.state.principal_resolver = None

    health_router = APIRouter()

    @health_router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    auth_router = APIRouter(prefix="/auth", tags=["auth"])

    @auth_router.post("/login")
    def login(payload: dict[str, str]) -> dict[str, str]:
        user_id = uuid.UUID(payload["user_id"])
        tenant_id = uuid.UUID(payload["tenant_id"])
        membership_id = uuid.UUID(payload["membership_id"])
        token, rec = app.state.auth_service.create_session(user_id, tenant_id)
        if hasattr(app.state, "pg_session_store") and app.state.pg_session_store is not None:
            app.state.pg_session_store.save(rec, membership_id=membership_id, snapshot_version=1)
        return {"access_token": token, "token_type": "bearer"}

    @auth_router.post("/logout")
    def logout(session: SessionRecord = Depends(get_current_session)) -> dict[str, str]:
        if hasattr(app.state, "pg_session_store") and app.state.pg_session_store is not None:
            app.state.pg_session_store.revoke(session.session_id, session.tenant_id)
        else:
            session.revoked = True
        return {"status": "logged_out"}

    @auth_router.get("/me")
    def me(session: SessionRecord = Depends(get_current_session)) -> dict[str, str]:
        return {
            "user_id": str(session.user_id),
            "tenant_id": str(session.tenant_id),
        }

    tenant_router = APIRouter(prefix="/tenants/{tenant_id}", tags=["tenants"])

    @tenant_router.get("/workspaces/{workspace_id}")
    def read_workspace(
        tenant_id: uuid.UUID,
        workspace_id: uuid.UUID,
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, str]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "workspaces:read")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return {"tenant_id": str(tenant_id), "workspace_id": str(workspace_id)}

    app.include_router(health_router)
    app.include_router(auth_router)

    @tenant_router.post("/sessions/{session_id}/revoke")
    def revoke_session_endpoint(
        tenant_id: uuid.UUID,
        session_id: uuid.UUID,
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, str]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "sessions:revoke")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        if hasattr(app.state, "pg_session_store") and app.state.pg_session_store is not None:
            app.state.pg_session_store.revoke(session_id, tenant_id)
        return {"status": "revoked"}

    @tenant_router.post("/memberships/{membership_id}/roles/{role_id}/revoke")
    def revoke_role_endpoint(
        tenant_id: uuid.UUID,
        membership_id: uuid.UUID,
        role_id: uuid.UUID,
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, str]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "roles:revoke")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        if hasattr(app.state, "pg_rbac_store") and app.state.pg_rbac_store is not None:
            app.state.pg_rbac_store.revoke_role(tenant_id, membership_id, role_id)
        return {"status": "revoked"}

    @tenant_router.post("/bots")
    def create_bot_endpoint(
        tenant_id: uuid.UUID,
        payload: dict[str, str],
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, str]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "bots:create")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return app.state.domain_service.create_bot(tenant_id, payload["name"])

    @tenant_router.get("/bots")
    def list_bots_endpoint(
        tenant_id: uuid.UUID,
        limit: int = 50,
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, object]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "bots:read")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return {"items": app.state.domain_service.list_bots(tenant_id, limit=limit)}

    @tenant_router.post("/channels")
    def create_channel_endpoint(
        tenant_id: uuid.UUID,
        payload: dict[str, str],
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, str]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "channels:create")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return app.state.domain_service.create_channel(tenant_id, payload["kind"], payload["name"])

    @tenant_router.post("/assignments")
    def assign_bot_channel_endpoint(
        tenant_id: uuid.UUID,
        payload: dict[str, str],
        session: SessionRecord = Depends(get_current_session),
    ) -> dict[str, str]:
        resolver = app.state.principal_resolver
        if resolver is None:
            raise HTTPException(status_code=503, detail="Principal resolver not configured")
        principal: Principal = resolver(session)
        try:
            authorize_request(principal, tenant_id, "assignments:create")
        except RBACError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return app.state.domain_service.assign_bot_channel(
            tenant_id, uuid.UUID(payload["bot_id"]), uuid.UUID(payload["channel_id"])
        )

    app.include_router(tenant_router)
    return app
