import httpx
import os
from app.models.schemas import Violation

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181")


async def check_policy(mr, strict_mode: bool = False) -> list[Violation]:
    """
    Sends MR metadata to OPA and evaluates against compliance-policy.rego.
    Returns a list of policy violations (denials from OPA).
    """
    mr_attrs = mr.attributes if hasattr(mr, "attributes") else {}

    # Build the input document for OPA
    opa_input = {
        "input": {
            "approvals_count": len(mr_attrs.get("approved_by", [])),
            "test_coverage": mr_attrs.get("diff_stats", {}).get("coverage", 0),
            "target_branch": mr_attrs.get("target_branch", ""),
            "source_branch": mr_attrs.get("source_branch", ""),
            "has_security_file": False,  # extend: check if SECURITY.md exists in repo
            "labels": mr_attrs.get("labels", []),
            "strict_mode": strict_mode,
        }
    }

    violations = []
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{OPA_URL}/v1/data/compliance/deny",
                json=opa_input
            )
            response.raise_for_status()
            denials = response.json().get("result", [])

        for denial_msg in denials:
            violations.append(Violation(
                type="policy_violation",
                severity="high",
                detail=denial_msg
            ))

    except httpx.ConnectError:
        print("[PolicyEngine] Warning: OPA is not reachable. Policy checks skipped.")
    except Exception as e:
        print(f"[PolicyEngine] Warning: {e}")

    return violations
