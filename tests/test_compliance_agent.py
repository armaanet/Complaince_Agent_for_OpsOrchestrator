"""
test_compliance_agent.py
------------------------
Basic tests for the compliance agent.

We test:
1. That the checker finds known violations in sample code
2. That clean code produces no findings
3. That the report structure is correct
4. That severity sorting works

In Python, functions starting with "test_" are automatically
discovered and run by pytest (the standard Python test runner).

Run tests with: python -m pytest tests/ -v
"""

import sys
import os
import json

# Add parent directory to path so we can import our agent modules
# This is needed because tests/ is a subdirectory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.compliance_checker import run_compliance_check
from agent.reporter import generate_mr_comment, generate_audit_report


# ── Test Data ─────────────────────────────────────────────────────────────────

CLEAN_PAYLOAD = {
    "scan_id": "test-clean-001",
    "project_id": "test-project",
    "mr_iid": 1,
    "triggered_by": "test",
    "timestamp": "2026-03-15T10:00:00Z",
    "files": [
        {
            "path": "src/utils/helper.py",
            "language": "python",
            "content": (
                "def add(a, b):\n"
                "    return a + b\n"
                "\n"
                "def greet(name):\n"
                "    return f'Hello, {name}'\n"
            )
        }
    ]
}

DIRTY_PAYLOAD = {
    "scan_id": "test-dirty-001",
    "project_id": "test-project",
    "mr_iid": 2,
    "triggered_by": "merge_request",
    "timestamp": "2026-03-15T10:00:00Z",
    "files": [
        {
            "path": "src/auth.py",
            "language": "python",
            "content": (
                "import logging\n"
                "import hashlib\n"
                "\n"
                "API_KEY = 'sk-abcdef1234567890'\n"  # SOC2-001
                "DB_PASSWORD = 'admin123'\n"           # SOC2-001
                "\n"
                "def login(username, password):\n"
                "    logging.info(f'password: {password}')\n"  # GDPR-001
                "    hash = hashlib.md5(password.encode()).hexdigest()\n"  # ISO-001
                "    return True\n"
            )
        }
    ]
}


# ── Tests ──────────────────────────────────────────────────────────────────────

def test_clean_code_passes():
    """Clean code with no violations should get status PASS."""
    report = run_compliance_check(CLEAN_PAYLOAD)
    assert report["compliance_status"] == "PASS", (
        f"Expected PASS, got {report['compliance_status']}. "
        f"Findings: {report['findings']}"
    )
    assert report["total_findings"] == 0


def test_dirty_code_fails():
    """Code with CRITICAL/HIGH violations should get status FAIL."""
    report = run_compliance_check(DIRTY_PAYLOAD)
    assert report["compliance_status"] == "FAIL", (
        f"Expected FAIL, got {report['compliance_status']}"
    )
    assert report["total_findings"] > 0


def test_findings_are_sorted_by_severity():
    """CRITICAL findings should appear before HIGH, HIGH before MEDIUM, etc."""
    report = run_compliance_check(DIRTY_PAYLOAD)
    findings = report["findings"]

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for i in range(len(findings) - 1):
        current = severity_order[findings[i]["severity"]]
        next_f = severity_order[findings[i + 1]["severity"]]
        assert current <= next_f, (
            f"Finding {i} ({findings[i]['severity']}) should come before "
            f"finding {i+1} ({findings[i+1]['severity']})"
        )


def test_report_structure():
    """Report should have all required fields."""
    report = run_compliance_check(DIRTY_PAYLOAD)

    required_keys = [
        "scan_id", "compliance_status", "frameworks_checked",
        "files_scanned", "summary", "total_findings", "findings"
    ]
    for key in required_keys:
        assert key in report, f"Missing key: {key}"

    # Summary should have all four severities
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        assert sev in report["summary"]


def test_gdpr_pii_logging_detected():
    """GDPR-001 should catch password in f-string logging."""
    payload = {
        "scan_id": "test-gdpr",
        "project_id": "test",
        "mr_iid": 3,
        "triggered_by": "test",
        "timestamp": "2026-03-15T10:00:00Z",
        "files": [{
            "path": "app.py",
            "language": "python",
            "content": "logging.info(f'Login: {username}, password: {password}')\n"
        }]
    }
    report = run_compliance_check(payload)
    rule_ids = [f["rule_id"] for f in report["findings"]]
    assert "GDPR-001" in rule_ids, f"Expected GDPR-001, got: {rule_ids}"


def test_soc2_hardcoded_secret_detected():
    """SOC2-001 should catch hardcoded API keys."""
    payload = {
        "scan_id": "test-soc2",
        "project_id": "test",
        "mr_iid": 4,
        "triggered_by": "test",
        "timestamp": "2026-03-15T10:00:00Z",
        "files": [{
            "path": "config.py",
            "language": "python",
            "content": "API_KEY = 'sk-abcdef1234567890abcdef'\n"
        }]
    }
    report = run_compliance_check(payload)
    rule_ids = [f["rule_id"] for f in report["findings"]]
    assert "SOC2-001" in rule_ids, f"Expected SOC2-001, got: {rule_ids}"


def test_mr_comment_generated():
    """MR comment should be non-empty Markdown string."""
    report = run_compliance_check(DIRTY_PAYLOAD)
    comment = generate_mr_comment(report)
    assert isinstance(comment, str)
    assert len(comment) > 100
    assert "Compliance Agent" in comment


def test_audit_report_generated():
    """Audit report should contain legal references."""
    report = run_compliance_check(DIRTY_PAYLOAD)
    audit = generate_audit_report(report)
    assert isinstance(audit, str)
    assert "GDPR" in audit or "SOC2" in audit or "HIPAA" in audit or "ISO" in audit


def test_sample_file_integration():
    """Test against the realistic sample_security_output.json file."""
    sample_path = os.path.join(os.path.dirname(__file__), "sample_security_output.json")

    if not os.path.exists(sample_path):
        print("Skipping: sample file not found")
        return

    with open(sample_path) as f:
        payload = json.load(f)

    report = run_compliance_check(payload)

    # The sample file has multiple obvious violations
    assert report["total_findings"] > 0, "Sample file should have compliance findings"
    assert report["compliance_status"] in ("FAIL", "WARNING")

    print(f"\n  Sample scan: {report['total_findings']} findings | Status: {report['compliance_status']}")
    print(f"  CRITICAL: {report['summary']['CRITICAL']} | HIGH: {report['summary']['HIGH']}")


# ── Manual runner (if not using pytest) ───────────────────────────────────────

if __name__ == "__main__":
    tests = [
        test_clean_code_passes,
        test_dirty_code_fails,
        test_findings_are_sorted_by_severity,
        test_report_structure,
        test_gdpr_pii_logging_detected,
        test_soc2_hardcoded_secret_detected,
        test_mr_comment_generated,
        test_audit_report_generated,
        test_sample_file_integration,
    ]

    passed = 0
    failed = 0

    print("Running compliance agent tests...\n")

    for test_fn in tests:
        try:
            test_fn()
            print(f"  ✅ {test_fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  ❌ {test_fn.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"  💥 {test_fn.__name__}: {type(e).__name__}: {e}")
            failed += 1

    print(f"\n{passed} passed, {failed} failed")
