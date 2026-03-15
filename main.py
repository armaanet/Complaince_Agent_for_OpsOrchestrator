"""
main.py — Compliance Agent Entry Point
---------------------------------------
This is what gets called when the compliance agent runs.

It can be triggered in two ways:

1. FROM SECURITY AGENT (pipeline integration):
   The security agent calls this with a JSON payload file path.
   Usage: python main.py --input path/to/security_output.json

2. STANDALONE (for testing):
   Usage: python main.py --input tests/sample_security_output.json

Flow:
  Security Agent Output (JSON)
        ↓
  compliance_checker.run_compliance_check()
        ↓
  reporter.generate_mr_comment()       → posted to GitLab MR
  reporter.generate_audit_report()     → saved as GitLab Issue
        ↓
  Output JSON written to --output file (for next agent in chain)
"""

import argparse
import json
import sys
import os
from datetime import datetime

from agent.compliance_checker import run_compliance_check
from agent.reporter import generate_mr_comment, generate_audit_report
from agent.gitlab_integration import post_mr_comment, create_compliance_issue, set_mr_label


def main():
    # argparse lets you pass command-line arguments to a Python script.
    # sys.argv contains the list of arguments passed to the script.
    parser = argparse.ArgumentParser(
        description="OpsOrchestrator Compliance Agent — checks code for regulatory violations"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Path to JSON file from security agent (or direct JSON string)"
    )

    parser.add_argument(
        "--output",
        default="compliance_report.json",
        help="Path to write the compliance report JSON (default: compliance_report.json)"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",  # Makes this a flag: present = True, absent = False
        default=True,
        help="Print results instead of posting to GitLab (default: True)"
    )

    parser.add_argument(
        "--live",
        action="store_true",
        default=False,
        help="Actually post to GitLab (requires GITLAB_TOKEN env var)"
    )

    args = parser.parse_args()

    # --live overrides --dry-run
    dry_run = not args.live

    # ── Step 1: Load the security agent's output ──────────────────────────────
    print(f"\n📥 Loading security agent output from: {args.input}")

    try:
        # Try reading as a file path first
        if os.path.exists(args.input):
            with open(args.input, "r") as f:
                payload = json.load(f)
        else:
            # Try parsing as a raw JSON string (useful when called from pipeline)
            payload = json.loads(args.input)
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(f"❌ Error loading input: {e}")
        sys.exit(1)  # Exit with error code 1 (non-zero = failure in shell/CI)

    print(f"✅ Loaded payload for project: {payload.get('project_id', 'unknown')}")
    print(f"   Files to scan: {len(payload.get('files', []))}")
    print(f"   Triggered by: {payload.get('triggered_by', 'unknown')}")

    # ── Step 2: Run compliance checks ─────────────────────────────────────────
    print("\n🔍 Running compliance checks...")
    print("   Frameworks: GDPR, SOC2, HIPAA, ISO 27001")

    report = run_compliance_check(payload)

    # Quick summary print
    print(f"\n📊 Results:")
    print(f"   Status: {report['compliance_status']}")
    print(f"   CRITICAL: {report['summary']['CRITICAL']}")
    print(f"   HIGH:     {report['summary']['HIGH']}")
    print(f"   MEDIUM:   {report['summary']['MEDIUM']}")
    print(f"   LOW:      {report['summary']['LOW']}")
    print(f"   Total findings: {report['total_findings']}")

    # ── Step 3: Generate reports ───────────────────────────────────────────────
    print("\n📝 Generating reports...")

    mr_comment = generate_mr_comment(report)
    audit_report = generate_audit_report(report)

    # ── Step 4: Post to GitLab (or dry run) ────────────────────────────────────
    mr_iid = report.get("mr_iid")

    if mr_iid:
        print(f"\n🚀 Posting to GitLab MR !{mr_iid}...")

        # Post the MR comment
        post_mr_comment(mr_iid, mr_comment, dry_run=dry_run)

        # Create a compliance issue if there are any findings
        if report["total_findings"] > 0:
            worst_severity = next(
                (s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
                 if report["summary"][s] > 0),
                "LOW"
            )
            issue_title = (
                f"[Compliance] MR !{mr_iid} — {report['compliance_status']} "
                f"— {report['total_findings']} findings"
            )
            create_compliance_issue(
                title=issue_title,
                report_markdown=audit_report,
                severity=worst_severity,
                mr_iid=mr_iid,
                dry_run=dry_run
            )

        # Set the MR label
        set_mr_label(mr_iid, report["compliance_status"], dry_run=dry_run)
    else:
        print("\n⚠️  No MR IID in payload — skipping GitLab posting.")

    # ── Step 5: Save output JSON ───────────────────────────────────────────────
    # Save the full report as JSON — this can be consumed by the next agent
    # in the OpsOrchestrator chain (e.g., Reporting Agent for standups)
    output_data = {
        "report": report,
        "mr_comment": mr_comment,
        "audit_report": audit_report,
    }

    with open(args.output, "w") as f:
        json.dump(output_data, f, indent=2)

    print(f"\n💾 Full report saved to: {args.output}")

    # ── Step 6: Exit code ─────────────────────────────────────────────────────
    # In CI/CD pipelines, exit code matters:
    # 0 = success (pipeline continues)
    # 1 = failure (pipeline can be blocked)
    # We exit with 1 only on CRITICAL findings to block the merge.
    # HIGH findings warn but don't block (team can override).

    if report["compliance_status"] == "FAIL" and report["summary"]["CRITICAL"] > 0:
        print("\n🚨 CRITICAL compliance issues found. Exiting with code 1.")
        print("   This would block the CI/CD pipeline in production.")
        sys.exit(1)
    else:
        print("\n✅ Compliance check complete.")
        sys.exit(0)


if __name__ == "__main__":
    main()
