import redis.asyncio as aioredis
import os

_redis = None


async def get_redis():
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(os.getenv("REDIS_URL"), decode_responses=True)
    return _redis


async def is_duplicate(event_id: str) -> bool:
    """
    Returns True if this event_id was already seen in the last 60 seconds.
    Uses Redis SET NX (set if not exists) with a 60s TTL.
    """
    r = await get_redis()
    key = f"dedup:{event_id}"
    result = await r.set(key, "1", nx=True, ex=60)
    # result is None if key already existed (duplicate), True if newly set
    return result is None


async def push_job(payload: dict):
    """Push validated job payload onto the Redis processing queue."""
    import json
    r = await get_redis()
    await r.lpush("compliance_jobs", json.dumps(payload))
