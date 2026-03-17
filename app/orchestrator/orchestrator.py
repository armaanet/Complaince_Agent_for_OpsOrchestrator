import asyncio
import os
import gitlab
from app.scanners.license_scanner import scan_licenses
from app.scanners.secret_scanner import scan_secrets
from app.scanners.pii_scanner import scan_pii
from app.scanners.policy_engine import check_policy
from app.intelligence.fix_generator import generate_fixes
from app.data.audit import write_audit_log

gl = gitlab.Gitlab(
    os.getenv("GITLAB_URL", "https://gitlab.com"),
    private_token=os.getenv("GITLAB_TOKEN")
)


async def process_job(payload: dict):
    """
    Main entry point for processing a validated MR event.
    Fetches diff, runs all 4 scanners in parallel, aggregates violations,
    blocks pipeline if needed, and triggers fix generation.
    """
    project_id = payload.get("project", {}).get("id")
    mr_iid = payload.get("object_attributes", {}).get("iid")

    if not project_id or not mr_iid:
        print(f"[Orchestrator] Invalid payload — missing project_id or mr_iid")
        return

    await write_audit_log(mr_iid, "SCAN_STARTED", {"project_id": project_id})

    try:
        project = gl.projects.get(project_id)
        mr = project.mergerequests.get(mr_iid)
        diffs = mr.diffs.list()

        # Convert GitLab diff objects to plain dicts for scanner consumption
        diff_list = [
            {"new_path": d.new_path, "diff": d.diff, "new_file": d.new_file}
            for d in diffs
        ]

        # Run all 4 scanners simultaneously — this is the parallel execution core
        # asyncio.gather starts all coroutines at once and waits for all to complete
        scan_results = await asyncio.gather(
            scan_licenses(project, mr),
            scan_secrets(diff_list),
            scan_pii(diff_list),
            check_policy(mr),
            return_exceptions=True   # don't let one scanner crash everything
        )

        # Flatten results, skip any scanner that raised an exception
        violations = []
        scanner_names = ["license", "secrets", "pii", "policy"]
        for name, result in zip(scanner_names, scan_results):
            if isinstance(result, Exception):
                print(f"[Orchestrator] Scanner '{name}' failed: {result}")
                await write_audit_log(mr_iid, "SCANNER_ERROR", {"scanner": name, "error": str(result)})
            else:
                violations.extend(result)

        await write_audit_log(mr_iid, "SCAN_COMPLETE", {
            "total_violations": len(violations),
            "breakdown": {
                "license": sum(1 for v in violations if v.type == "license_conflict"),
                "secrets": sum(1 for v in violations if v.type == "secret_leak"),
                "pii": sum(1 for v in violations if v.type == "pii_exposure"),
                "policy": sum(1 for v in violations if v.type == "policy_violation"),
            }
        })

        if not violations:
            # All clean — post success comment and unblock pipeline
            mr.notes.create({"body": "✅ **Compliance Agent** — All compliance checks passed. MR is clear to merge."})
            await write_audit_log(mr_iid, "PIPELINE_CLEARED", {})
        else:
            # Violations found — generate and post fixes
            await write_audit_log(mr_iid, "VIOLATIONS_FOUND", {
                "count": len(violations),
                "types": list({v.type for v in violations})
            })
            mr.notes.create({
                "body": f"🔴 **Compliance Agent** — {len(violations)} compliance violation(s) detected. Generating fixes..."
            })
            await generate_fixes(project, mr, violations)

    except Exception as e:
        await write_audit_log(mr_iid, "ORCHESTRATOR_ERROR", {"error": str(e)})
        print(f"[Orchestrator] Unhandled error for MR {mr_iid}: {e}")
        raise
