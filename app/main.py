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


@app.get("/config/strict-mode")
async def get_strict_mode():
    """Returns the current state of Strict Compliance Mode."""
    import redis.asyncio as aioredis
    r = aioredis.from_url(os.getenv("REDIS_URL"), decode_responses=True)
    val = await r.get("config:strict_mode")
    return {"strict_mode": val == "true"}


@app.post("/config/strict-mode")
async def set_strict_mode(payload: dict):
    """Sets the state of Strict Compliance Mode."""
    import redis.asyncio as aioredis
    r = aioredis.from_url(os.getenv("REDIS_URL"), decode_responses=True)
    is_strict = payload.get("strict_mode", False)
    await r.set("config:strict_mode", "true" if is_strict else "false")
    return {"status": "updated", "strict_mode": is_strict}


@app.get("/audit/{mr_iid}")
async def get_audit(mr_iid: int):
    """Returns full audit trail for a given MR — consumed by Vue.js frontend."""
    from app.data.audit import get_audit_trail
    return await get_audit_trail(mr_iid)
