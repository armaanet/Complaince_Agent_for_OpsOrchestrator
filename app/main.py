from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.gateway.webhook import router as webhook_router
from app.data.db import init_db
import os

app = FastAPI(
    title="Compliance Agent",
    description="Autonomous GitLab compliance enforcement agent",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],   # restrict in production
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(webhook_router, prefix="/webhook", tags=["Webhooks"])


@app.on_event("startup")
async def startup():
    await init_db()
    print("✅ Compliance Agent started. Database initialised.")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "compliance-agent"}


@app.get("/audit/{mr_iid}")
async def get_audit(mr_iid: int):
    """Returns full audit trail for a given MR — consumed by Vue.js frontend."""
    from app.data.audit import get_audit_trail
    return await get_audit_trail(mr_iid)
