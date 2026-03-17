import os
import litellm
from app.models.schemas import Violation

async def scan_ai_policies(diffs: list, strict_mode: bool = False) -> list[Violation]:
    """
    Evaluates MR diffs against arbitrary natural-language policies set by the user.
    """
    violations = []
    custom_policies = os.getenv("CUSTOM_POLICIES")
    if not custom_policies:
        return violations

    model = os.getenv("AI_MODEL", "claude-3-5-sonnet-20240620")
    api_key = os.getenv("AI_API_KEY")

    for diff_obj in diffs:
        diff_text = diff_obj.get("diff", "")
        file_path = diff_obj.get("new_path", "unknown")

        if file_path.endswith((".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".md", ".json", ".lock")):
            continue

        if not diff_text.strip():
            continue

        prompt = f"""You are an expert AI compliance scanner.
Review the following code diff against these custom compliance policies:

POLICIES:
{custom_policies}

DIFF FOR FILE {file_path}:
{diff_text}

Analyze the added lines (+ lines) or overall logic changes. Do they violate ANY of the policies?
If there is a violation, output exactly one line containing "**VIOLATION**", followed by a brief explanation of why.
If no violation, output "NO_VIOLATION". Do not output anything else.
"""

        try:
            response = await litellm.acompletion(
                model=model,
                api_key=api_key,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=300
            )

            result = response.choices[0].message.content.strip()

            if "**VIOLATION**" in result:
                detail = result.replace("**VIOLATION**", "").strip()
                severity = "critical" if strict_mode else "high"
                violations.append(Violation(
                    type="policy_violation",
                    severity=severity,
                    file=file_path,
                    detail=f"AI Scanner flagged custom policy violation: {detail}"
                ))
        except Exception as e:
            print(f"[AI Scanner] Error: {e}")

    return violations
