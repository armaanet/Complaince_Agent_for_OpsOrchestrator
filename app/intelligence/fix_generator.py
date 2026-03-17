import anthropic
import os
from app.models.schemas import Violation, Fix
from app.data.audit import write_audit_log

client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

# Tool definition — Claude MUST call this tool. It never returns free text.
FIX_TOOL = {
    "name": "propose_fix",
    "description": "Propose a precise, minimal code fix for a compliance violation detected in a GitLab MR",
    "input_schema": {
        "type": "object",
        "properties": {
            "diff": {
                "type": "string",
                "description": "A minimal unified diff (--- a/file, +++ b/file format) that resolves the violation. Only change what is strictly necessary."
            },
            "explanation": {
                "type": "string",
                "description": "A clear, developer-friendly explanation of what the violation is and why it matters"
            },
            "impact": {
                "type": "string",
                "description": "Specific risk or consequence if this violation is left unresolved in production"
            },
            "fix_type": {
                "type": "string",
                "enum": ["remove_line", "replace_line", "add_to_gitignore", "refactor", "config_change"],
                "description": "Category of fix being applied"
            }
        },
        "required": ["diff", "explanation", "impact", "fix_type"]
    }
}


def _build_prompt(violation: Violation, diff_context: str = "", strict_mode: bool = False) -> str:
    prompt = f"""You are a senior security and compliance engineer performing an automated code review.

A compliance violation has been detected in a GitLab merge request:

VIOLATION TYPE: {violation.type}
SEVERITY: {violation.severity}
FILE: {violation.file or "unknown"}
LINE: {violation.line or "unknown"}
DETAIL: {violation.detail}
{f"ENTITY TYPE: {violation.entity_type}" if violation.entity_type else ""}

{f"SURROUNDING CODE CONTEXT:\\n{diff_context}" if diff_context else ""}

You MUST call the propose_fix tool. Provide:
1. A minimal unified diff that resolves this exact violation
2. A plain-language explanation a junior developer can understand
3. The specific risk if left unresolved
4. The fix category

CRITICAL RULES FOR THE DIFF:
- Only change the minimum number of lines necessary
- Do not refactor, rename, or restructure anything beyond the violation
- If removing a secret, replace it with an environment variable reference
- If removing PII, replace with a placeholder comment explaining what should be there instead
- The diff must be syntactically valid for the file type"""

    if strict_mode:
        prompt += "\n\n*** STRICT COMPLIANCE MODE IS ACTIVE ***\n"
        prompt += "- You are acting as an absolute safety barrier. There is ZERO tolerance for any violations.\n"
        prompt += "- You MUST apply the most restrictive and defensive fix possible.\n"
        prompt += "- Ensure 100% safety margins. If there's any ambiguity, remove or quarantine the offending code."

    return prompt


async def generate_fixes(project, mr, violations: list[Violation], strict_mode: bool = False) -> list[Fix]:
    """
    For each violation, calls Claude Sonnet with the propose_fix tool.
    Posts the result as a structured comment on the GitLab MR.
    Stores pending fixes in Redis so the fix engine can apply them on approval.
    """
    import json
    import redis.asyncio as aioredis
    r = aioredis.from_url(os.getenv("REDIS_URL"), decode_responses=True)

    fixes = []
    mr_iid = mr.iid

    for i, violation in enumerate(violations):
        try:
            response = client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=1500,
                tools=[FIX_TOOL],
                tool_choice={"type": "tool", "name": "propose_fix"},
                messages=[{"role": "user", "content": _build_prompt(violation, strict_mode=strict_mode)}]
            )

            # Extract the tool call result — guaranteed by tool_choice: force
            tool_input = next(
                (block.input for block in response.content if block.type == "tool_use"),
                None
            )

            if not tool_input:
                continue

            fix = Fix(violation=violation, **tool_input)
            fixes.append(fix)

            # Store fix in Redis so fix_engine can retrieve it on /compliance approve
            fix_key = f"pending_fix:{mr_iid}:{i}"
            await r.setex(fix_key, 3600, json.dumps({  # expires in 1 hour
                "violation": violation.model_dump(),
                "diff": fix.diff,
                "file": violation.file,
                "fix_index": i
            }))

            # Post structured comment to GitLab MR
            severity_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(violation.severity, "⚪")
            comment = f"""{severity_emoji} **Compliance Agent — {violation.type.replace('_', ' ').title()}**

**File:** `{violation.file or 'unknown'}` {f"(line {violation.line_number})" if violation.line_number else ""}

**What was found:**
{fix.explanation}

**Proposed Fix:**
```diff
{fix.diff}
```

**Risk if unresolved:** {fix.impact}

---
> To apply this fix automatically, reply with: `/compliance approve`
> Fix reference: `{fix_key}`"""

            mr.notes.create({"body": comment})

            await write_audit_log(mr_iid, "FIX_PROPOSED", {
                "violation_type": violation.type,
                "severity": violation.severity,
                "file": violation.file,
                "fix_key": fix_key
            })

        except Exception as e:
            print(f"[FixGenerator] Error generating fix for {violation.type}: {e}")
            await write_audit_log(mr_iid, "FIX_GENERATION_FAILED", {
                "violation_type": violation.type,
                "error": str(e)
            })

    return fixes
