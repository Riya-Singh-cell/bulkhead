from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import a2a, agents, approvals, audit, auth, dashboard, evaluations, gateway, manifests, replay, sessions, upstream_servers
from app.core.database import Base, SessionLocal, engine, ensure_schema_columns
from app.core.security import hash_password
from app.models.user import User
from app.core.observability import MetricsMiddleware
from app.services.audit_service import ensure_audit_chain_head
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from fastapi.responses import Response


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    with SessionLocal() as db:
        ensure_audit_chain_head(db)
        if db.query(User).count() == 0:
            db.add(
                User(
                    email="admin@example.com",
                    password_hash=hash_password("admin123"),
                    role="administrator",
                )
            )
        db.commit()
    yield


app = FastAPI(
    title="Bulkhead",
    description="Zero-trust security gateway for MCP and A2A AI agents",
    version="0.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(MetricsMiddleware)

app.include_router(auth.router, prefix="/api/v1")
app.include_router(dashboard.router, prefix="/api/v1")
app.include_router(agents.router, prefix="/api/v1")
app.include_router(gateway.router, prefix="/api/v1")
app.include_router(sessions.router, prefix="/api/v1")
app.include_router(approvals.router, prefix="/api/v1")
app.include_router(manifests.router, prefix="/api/v1")
app.include_router(upstream_servers.router, prefix="/api/v1")
app.include_router(audit.router, prefix="/api/v1")
app.include_router(replay.router, prefix="/api/v1")
app.include_router(evaluations.router, prefix="/api/v1")
app.include_router(a2a.router, prefix="/api/v1")


@app.get("/metrics")
def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
def health():
    return {"status": "healthy", "service": "bulkhead-api"}
