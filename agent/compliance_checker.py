"""
compliance_checker.py
---------------------
This is the brain of the compliance agent.

It receives the parsed payload from the security agent and:
1. Loops through every file in the payload
2. Runs every compliance framework's rules against each file
3. Collects all findings into a structured result

Think of it like a spell-checker, but for legal compliance rules.
Each "spell checker dictionary" is a different compliance framework.
"""

from .rules import ALL_FRAMEWORKS

# Severity ranking — used to sort and prioritize findings
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def run_compliance_check(security_agent_payload: dict) -> dict:
    """
    Main entry point. Takes the full payload from the security agent
    and returns a structured compliance report.

    Parameters:
    -----------
    security_agent_payload : dict
        JSON payload from the security agent. Must have a 'files' key
        containing a list of {path, language, content} objects.

    Returns:
    --------
    dict — structured compliance report with:
        - summary: counts per severity
        - findings: all individual violations, sorted by severity
        - compliance_status: PASS / FAIL / WARNING
        - frameworks_checked: which regulations were applied
        - metadata: scan info (project, MR, timestamp)
    """

    files = security_agent_payload.get("files", [])
    all_findings = []

    # Loop through every file provided by the security agent
    for file_obj in files:
        file_path = file_obj.get("path", "unknown")
        content = file_obj.get("content", "")

        # Skip empty files
        if not content.strip():
            continue

        # Run every compliance framework against this file.
        # ALL_FRAMEWORKS is the list from rules/__init__.py
        # Each framework module has a check(path, content) function
        for framework_module in ALL_FRAMEWORKS:
            findings = framework_module.check(file_path, content)
            all_findings.extend(findings)

    # Sort findings: CRITICAL first, then HIGH, MEDIUM, LOW
    # The key= parameter tells sort() how to compare items
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

    # Build summary counts
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in all_findings:
        sev = finding.get("severity", "LOW")
        summary[sev] = summary.get(sev, 0) + 1

    # Determine overall compliance status
    # FAIL = any CRITICAL or HIGH finding
    # WARNING = only MEDIUM/LOW findings
    # PASS = no findings at all
    if summary["CRITICAL"] > 0 or summary["HIGH"] > 0:
        status = "FAIL"
    elif summary["MEDIUM"] > 0 or summary["LOW"] > 0:
        status = "WARNING"
    else:
        status = "PASS"

    # Which frameworks were active during this scan
    frameworks_checked = [m.FRAMEWORK for m in ALL_FRAMEWORKS]

    # Which files had at least one finding
    affected_files = list({f["file"] for f in all_findings})

    return {
        "scan_id": security_agent_payload.get("scan_id", "unknown"),
        "project_id": security_agent_payload.get("project_id", "unknown"),
        "mr_iid": security_agent_payload.get("mr_iid"),
        "triggered_by": security_agent_payload.get("triggered_by"),
        "timestamp": security_agent_payload.get("timestamp"),
        "compliance_status": status,
        "frameworks_checked": frameworks_checked,
        "files_scanned": len(files),
        "files_with_findings": len(affected_files),
        "affected_files": affected_files,
        "summary": summary,
        "total_findings": len(all_findings),
        "findings": all_findings,
    }
