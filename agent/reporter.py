"""
reporter.py
-----------
Generates two types of output from compliance findings:

1. MR Comment (Markdown) — Posted directly on the GitLab Merge Request.
   Developers see this immediately when they open the MR.
   Should be clear, actionable, not overwhelming.

2. Audit Report (Markdown) — A full detailed report for compliance officers.
   Contains all findings, legal references, and remediation steps.
   Can be saved as a GitLab Issue or Wiki page.

Why Markdown? GitLab renders Markdown beautifully in MR comments and issues.
"""

from datetime import datetime


# Emoji indicators for each severity level — makes it scannable at a glance
SEVERITY_EMOJI = {
    "CRITICAL": "🚨",
    "HIGH": "🔴",
    "MEDIUM": "🟡",
    "LOW": "🔵",
}

# Status badges for the top of the report
STATUS_BADGE = {
    "FAIL": "🔴 COMPLIANCE FAIL",
    "WARNING": "🟡 COMPLIANCE WARNING",
    "PASS": "✅ COMPLIANCE PASS",
}


def generate_mr_comment(report: dict) -> str:
    """
    Generates a concise Markdown comment for the GitLab MR.
    This is what developers see — should be actionable, not a wall of text.

    The comment has:
    - A status header (PASS / FAIL / WARNING)
    - Summary table (count per severity)
    - Top 5 most critical findings with line numbers
    - A note to check the full audit report for details
    """

    status = report["compliance_status"]
    summary = report["summary"]
    findings = report["findings"]
    badge = STATUS_BADGE[status]

    lines = []
    lines.append(f"## {badge} — Compliance Agent Scan")
    lines.append("")
    lines.append(
        f"Scanned **{report['files_scanned']} files** against "
        f"{', '.join(report['frameworks_checked'])}."
    )
    lines.append("")

    # Summary table — Markdown table syntax uses | for columns
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = summary.get(sev, 0)
        emoji = SEVERITY_EMOJI[sev]
        lines.append(f"| {emoji} {sev} | {count} |")
    lines.append("")

    if not findings:
        lines.append("✅ No compliance issues detected. Great work!")
        return "\n".join(lines)

    # Show top findings (CRITICAL and HIGH only in MR comment, keep it brief)
    priority_findings = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH")]
    shown = priority_findings[:5]  # Cap at 5 to avoid giant comments

    if shown:
        lines.append("### 🔍 Priority Findings")
        lines.append("")
        for f in shown:
            emoji = SEVERITY_EMOJI[f["severity"]]
            lines.append(f"#### {emoji} `{f['rule_id']}` — {f['rule_name']}")
            lines.append(f"**File:** `{f['file']}`  |  **Framework:** {f['framework']}  |  **Severity:** {f['severity']}")
            lines.append("")
            lines.append(f"> {f['description'][:200]}...")
            lines.append("")

            # Show matched lines
            lines.append("**Affected lines:**")
            lines.append("```")
            for ml in f["matched_lines"][:3]:  # Show max 3 lines per finding
                lines.append(f"Line {ml['line_number']}: {ml['content']}")
            lines.append("```")
            lines.append("")

            lines.append(f"**Fix:** {f['remediation'][:200]}")
            lines.append(f"**Legal Ref:** {f['legal_reference']}")
            lines.append("")
            lines.append("---")
            lines.append("")

    if len(priority_findings) > 5:
        lines.append(
            f"> ⚠️ {len(priority_findings) - 5} more high-priority findings not shown. "
            f"Check the full audit report."
        )
        lines.append("")

    lines.append(
        "_Compliance Agent — part of OpsOrchestrator | "
        f"Scan ID: `{report['scan_id']}`_"
    )

    return "\n".join(lines)


def generate_audit_report(report: dict) -> str:
    """
    Generates a full, detailed Markdown audit report.
    This is for compliance officers — comprehensive, with all legal references.

    Saved as a GitLab Issue with the 'compliance' label.
    """

    status = report["compliance_status"]
    badge = STATUS_BADGE[status]
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    lines = []

    # ── Header ────────────────────────────────────────────────────────────────
    lines.append(f"# {badge}")
    lines.append(f"## Compliance Audit Report — `{report['project_id']}`")
    lines.append("")
    lines.append(f"| Field | Value |")
    lines.append(f"|-------|-------|")
    lines.append(f"| Scan ID | `{report['scan_id']}` |")
    lines.append(f"| Report Generated | {now} |")
    lines.append(f"| Triggered By | {report['triggered_by']} |")
    lines.append(f"| MR Reference | !{report['mr_iid']} |")
    lines.append(f"| Frameworks | {', '.join(report['frameworks_checked'])} |")
    lines.append(f"| Files Scanned | {report['files_scanned']} |")
    lines.append(f"| Files With Findings | {report['files_with_findings']} |")
    lines.append(f"| Total Findings | {report['total_findings']} |")
    lines.append("")

    # ── Summary ───────────────────────────────────────────────────────────────
    lines.append("## Executive Summary")
    lines.append("")
    lines.append("| Severity | Count | Action Required |")
    lines.append("|----------|-------|-----------------|")
    action_map = {
        "CRITICAL": "Block merge — must fix before code ships",
        "HIGH": "Must fix before production release",
        "MEDIUM": "Fix within current sprint",
        "LOW": "Fix in next sprint / backlog",
    }
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = report["summary"].get(sev, 0)
        emoji = SEVERITY_EMOJI[sev]
        action = action_map[sev] if count > 0 else "—"
        lines.append(f"| {emoji} {sev} | {count} | {action} |")
    lines.append("")

    # ── Affected Files ────────────────────────────────────────────────────────
    if report["affected_files"]:
        lines.append("## Affected Files")
        lines.append("")
        for fp in report["affected_files"]:
            lines.append(f"- `{fp}`")
        lines.append("")

    # ── Full Findings ─────────────────────────────────────────────────────────
    lines.append("## Detailed Findings")
    lines.append("")

    if not report["findings"]:
        lines.append("✅ No compliance violations detected.")
    else:
        for i, f in enumerate(report["findings"], 1):
            emoji = SEVERITY_EMOJI[f["severity"]]
            lines.append(f"### {i}. {emoji} `{f['rule_id']}` — {f['rule_name']}")
            lines.append("")
            lines.append(f"| | |")
            lines.append(f"|--|--|")
            lines.append(f"| **Framework** | {f['framework']} |")
            lines.append(f"| **Severity** | {f['severity']} |")
            lines.append(f"| **File** | `{f['file']}` |")
            lines.append(f"| **Legal Reference** | {f['legal_reference']} |")
            lines.append("")
            lines.append("**Description:**")
            lines.append(f"> {f['description']}")
            lines.append("")
            lines.append("**Affected Lines:**")
            lines.append("```")
            for ml in f["matched_lines"]:
                lines.append(f"Line {ml['line_number']}: {ml['content']}")
            lines.append("```")
            lines.append("")
            lines.append("**Remediation Steps:**")
            lines.append(f"{f['remediation']}")
            lines.append("")
            lines.append("---")
            lines.append("")

    # ── Footer ────────────────────────────────────────────────────────────────
    lines.append("## Attestation")
    lines.append("")
    lines.append(
        "This report was generated automatically by the OpsOrchestrator "
        "Compliance Agent. It is intended to assist human review and does not "
        "constitute legal advice. All findings must be reviewed by a qualified "
        "compliance professional before audit submission."
    )
    lines.append("")
    lines.append(
        f"_Generated: {now} | Agent: OpsOrchestrator Compliance v1.0 | "
        f"Scan: `{report['scan_id']}`_"
    )

    return "\n".join(lines)
