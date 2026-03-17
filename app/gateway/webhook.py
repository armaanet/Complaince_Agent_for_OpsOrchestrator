import hmac
import hashlib
import json
import os
from fastapi import APIRouter, Request, HTTPException, BackgroundTasks
from app.gateway.dedup import is_duplicate, push_job
from app.orchestrator.orchestrator import process_job

router = APIRouter()
WEBHOOK_SECRET = os.getenv("GITLAB_WEBHOOK_SECRET", "").encode()


def _validate_hmac(body: bytes, token: str) -> bool:
    """
    GitLab sends the secret token in X-Gitlab-Token header.
    For basic token validation, compare directly.
    For HMAC mode (recommended), compute sha256.
    This implementation supports both modes.
    """
    # Direct token comparison (GitLab default mode)
    direct_match = hmac.compare_digest(
        token.encode(),
        WEBHOOK_SECRET
    )
    # HMAC sha256 mode
    computed = hmac.new(WEBHOOK_SECRET, body, hashlib.sha256).hexdigest()
    hmac_match = hmac.compare_digest(token, computed)
    return direct_match or hmac_match


@router.post("/gitlab")
async def receive_gitlab_webhook(request: Request, background_tasks: BackgroundTasks):
    body = await request.body()

    # Step 1 — HMAC validation. Reject immediately if invalid.
    token = request.headers.get("X-Gitlab-Token", "")
    if not _validate_hmac(body, token):
        raise HTTPException(status_code=401, detail="Webhook signature invalid")

    payload = json.loads(body)

    # Only process Merge Request events
    event_type = request.headers.get("X-Gitlab-Event", "")
    if "Merge Request" not in event_type and payload.get("object_kind") != "merge_request":
        return {"status": "ignored", "reason": "not a merge request event"}

    # Extract a stable event ID for deduplication
    event_id = str(payload.get("object_attributes", {}).get("last_commit", {}).get("id", ""))
    mr_iid = payload.get("object_attributes", {}).get("iid", "")
    dedup_key = f"{mr_iid}:{event_id}"

    if await is_duplicate(dedup_key):
        return {"status": "duplicate", "detail": "event already processed"}

    # Push to Redis queue and process in background
    await push_job(payload)
    background_tasks.add_task(process_job, payload)

    return {"status": "accepted", "mr_iid": mr_iid}


@router.post("/gitlab/comment")
async def receive_comment_webhook(request: Request, background_tasks: BackgroundTasks):
    """
    Receives comment events. Listens for '/compliance approve' trigger.
    When detected, applies the pending fix for that MR.
    """
    body = await request.body()
    token = request.headers.get("X-Gitlab-Token", "")
    if not _validate_hmac(body, token):
        raise HTTPException(status_code=401, detail="Webhook signature invalid")

    payload = json.loads(body)
    note_body = payload.get("object_attributes", {}).get("note", "")

    if "/compliance approve" in note_body.lower():
        from app.actions.fix_engine import apply_pending_fix
        project_id = payload["project"]["id"]
        mr_iid = payload["merge_request"]["iid"]
        background_tasks.add_task(apply_pending_fix, project_id, mr_iid)
        return {"status": "applying fix"}

    return {"status": "comment noted, no action"}
