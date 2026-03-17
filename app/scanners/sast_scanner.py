import subprocess
import json
from app.models.schemas import Violation

async def scan_sast(project, mr) -> list[Violation]:
    """
    Runs Bandit SAST scanner in the current directory.
    Only executed when strict_mode is enabled.
    """
    violations = []
    
    try:
        # Run bandit checks, reporting results in JSON format
        result = subprocess.run(
            ["bandit", "-r", ".", "-f", "json"],
            capture_output=True, text=True, timeout=60
        )
        
        # Bandit exits with 0 if no issues, 1 if issues found
        if result.stdout:
            data = json.loads(result.stdout)
            for issue in data.get("results", []):
                violations.append(Violation(
                    type="policy_violation",
                    severity=issue.get("issue_severity", "high").lower(),
                    file=issue.get("filename"),
                    line_number=issue.get("line_number"),
                    detail=f"SAST [Bandit]: {issue.get('issue_text')}"
                ))
    except Exception as e:
        print(f"[SASTScanner] Warning: could not run bandit. Is it installed? {e}")

    return violations
