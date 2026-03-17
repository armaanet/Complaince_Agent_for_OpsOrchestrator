import os
import json
import base64
import redis.asyncio as aioredis
import gitlab
from app.data.audit import write_audit_log

gl = gitlab.Gitlab(
    os.getenv("GITLAB_URL", "https://gitlab.com"),
    private_token=os.getenv("GITLAB_TOKEN")
)

MAX_ITERATIONS = int(os.getenv("MAX_RESCAN_ITERATIONS", "5"))


def _apply_patch_to_content(original: str, diff: str) -> str:
    """
    Applies a unified diff to a string of file content.
    Uses patch-ng library for safe, reliable application.
    Falls back to simple line replacement if patch fails.
    """
    try:
        import patch as patch_ng
        import io
        pset = patch_ng.fromstring(diff.encode())
        patched = pset.apply(b"", root=b"")
        if patched:
            return patched.decode("utf-8")
    except Exception:
        pass

    # Fallback: if Claude generated a simple line replacement diff,
    # parse it manually
    lines_to_remove = set()
    lines_to_add = []
    for line in diff.splitlines():
        if line.startswith("---") or line.startswith("+++") or line.startswith("@@"):
            continue
        if line.startswith("-"):
            lines_to_remove.add(line[1:].strip())
        elif line.startswith("+"):
            lines_to_add.append(line[1:])

    result_lines = []
    for line in original.splitlines():
        if line.strip() not in lines_to_remove:
            result_lines.append(line)
    result_lines.extend(lines_to_add)
    return "\n".join(result_lines)


async def apply_pending_fix(project_id: int, mr_iid: int):
    """
    Called when developer posts '/compliance approve' in the MR.
    Retrieves pending fix from Redis, applies it as a commit, then re-triggers scan.
    """
    r = aioredis.from_url(os.getenv("REDIS_URL"), decode_responses=True)

    # Find all pending fixes for this MR
    keys = await r.keys(f"pending_fix:{mr_iid}:*")
    if not keys:
        return

    project = gl.projects.get(project_id)
    mr = project.mergerequests.get(mr_iid)

    applied_count = 0
    for key in keys:
        fix_data_raw = await r.get(key)
        if not fix_data_raw:
            continue

        fix_data = json.loads(fix_data_raw)
        file_path = fix_data.get("file")
        diff = fix_data.get("diff", "")

        if not file_path or not diff:
            await r.delete(key)
            continue

        try:
            # Get current file content from GitLab
            file_obj = project.files.get(file_path=file_path, ref=mr.source_branch)
            current_content = base64.b64decode(file_obj.content).decode("utf-8")

            # Apply the diff
            new_content = _apply_patch_to_content(current_content, diff)

            # Commit the fix to the MR branch
            project.files.update(
                file_path=file_path,
                branch=mr.source_branch,
                content=new_content,
                commit_message=f"[Compliance Agent] Auto-fix: {fix_data['violation']['type']} in {file_path}",
                author_name="Compliance Agent",
                author_email="compliance-agent@system.internal"
            )

            await write_audit_log(mr_iid, "FIX_APPLIED", {
                "file": file_path,
                "violation_type": fix_data["violation"]["type"],
                "fix_key": key
            })

            await r.delete(key)
            applied_count += 1

        except Exception as e:
            await write_audit_log(mr_iid, "FIX_APPLICATION_FAILED", {
                "file": file_path,
                "error": str(e)
            })

    if applied_count > 0:
        mr.notes.create({"body": f"✅ **Compliance Agent** — {applied_count} fix(es) applied. Re-running compliance scan..."})

        # Trigger re-scan — but guard against infinite loops
        from app.orchestrator.orchestrator import process_job
        iteration_key = f"iteration:{mr_iid}"
        current_iter = int(await r.get(iteration_key) or 0)

        if current_iter >= MAX_ITERATIONS:
            mr.notes.create({"body": f"⚠️ **Compliance Agent** — Maximum scan iterations ({MAX_ITERATIONS}) reached. Manual review required."})
            await write_audit_log(mr_iid, "MAX_ITERATIONS_REACHED", {"iterations": current_iter})
            return

        await r.setex(iteration_key, 3600, str(current_iter + 1))
        await process_job({
            "project": {"id": project_id},
            "object_attributes": {"iid": mr_iid, "source_branch": mr.source_branch}
        })
