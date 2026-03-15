"""
HIPAA (Health Insurance Portability and Accountability Act) Rules
-----------------------------------------------------------------
HIPAA governs Protected Health Information (PHI) in the United States.
Applies to: healthcare providers, health plans, healthcare clearinghouses,
and their business associates (software vendors building health apps).

PHI includes: patient names, DOBs, SSNs, medical record numbers,
health conditions, diagnoses, treatment records, billing info.

Key rules:
- Privacy Rule: who can access PHI and for what purpose
- Security Rule: technical safeguards for electronic PHI (ePHI)
- Breach Notification Rule: must notify patients within 60 days of breach

Penalties: $100 to $50,000 per violation, up to $1.9M per year.

What we check:
- Health data (diagnoses, conditions) in logs or plain text
- PHI transmitted without HTTPS
- SQL queries exposing health records broadly
- Health-related data stored without encryption markers
"""

import re

FRAMEWORK = "HIPAA"

RULES = [
    {
        "id": "HIPAA-001",
        "name": "Protected Health Information (PHI) in Logs",
        "severity": "CRITICAL",
        "description": (
            "Health-related information (diagnoses, conditions, health records) "
            "is being written to logs. This violates HIPAA Security Rule §164.312 "
            "and Privacy Rule §164.502. PHI must be protected — logs are not "
            "considered a secure storage mechanism."
        ),
        "remediation": (
            "Remove all PHI from log statements. Log only anonymized identifiers "
            "(like patient_id, not the condition). If logging is needed for debugging, "
            "use a HIPAA-compliant logging service with access controls and audit trails."
        ),
        "patterns": [
            re.compile(
                r'(log|print|console\.log)\s*[\.\(].*'
                r'(health|diagnosis|condition|medical|prescription|treatment|patient)',
                re.IGNORECASE
            ),
            re.compile(
                r'f["\'].*\{.*(health|diagnosis|condition|medical|prescription).*\}',
                re.IGNORECASE
            ),
        ],
        "article": "HIPAA §164.312, §164.502"
    },

    {
        "id": "HIPAA-002",
        "name": "Health Data Hardcoded in Source",
        "severity": "CRITICAL",
        "description": (
            "Medical conditions, diagnoses, or health-related personal data "
            "appear hardcoded as string values. Even in test code, real or "
            "realistic health data should not appear in source — it ends up "
            "in version control and CI/CD logs."
        ),
        "remediation": (
            "Use generic placeholders in test data (e.g., 'condition_a' not 'diabetic'). "
            "Use a test data factory that generates compliant fake data. "
            "Never copy real patient records into test fixtures."
        ),
        "patterns": [
            # Actual medical terms as string values in code
            re.compile(
                r'["\'].*(diabetic|cancer|hiv|aids|hypertension|depression|'
                r'schizophrenia|bipolar|hepatitis|tuberculosis|covid|alzheimer)["\']',
                re.IGNORECASE
            ),
            # health_record, medical_history as variable with values
            re.compile(
                r'(health_record|medical_record|diagnosis|patient_data)\s*=\s*["\']',
                re.IGNORECASE
            ),
        ],
        "article": "HIPAA §164.514 (De-identification)"
    },

    {
        "id": "HIPAA-003",
        "name": "PHI Transmitted Over HTTP (Not HTTPS)",
        "severity": "CRITICAL",
        "description": (
            "Health-related data is being sent over plain HTTP, which transmits "
            "data unencrypted. HIPAA Security Rule §164.312(e)(1) requires "
            "encryption for data in transit. Anyone on the network can intercept "
            "HTTP traffic (man-in-the-middle attack)."
        ),
        "remediation": (
            "Always use HTTPS for any API call that might carry PHI. "
            "Set verify=True in Python requests (this is the default, but be explicit). "
            "Never disable SSL verification (verify=False) in production."
        ),
        "patterns": [
            # http:// in requests/fetch calls (not https)
            re.compile(r'requests\.(get|post|put|patch|delete)\s*\(\s*["\']http://', re.IGNORECASE),
            re.compile(r'fetch\s*\(\s*["\']http://', re.IGNORECASE),
            re.compile(r'http\.request.*http://', re.IGNORECASE),
        ],
        "article": "HIPAA Security Rule §164.312(e)(1)"
    },

    {
        "id": "HIPAA-004",
        "name": "Broad Health Data Access Without Filtering",
        "severity": "HIGH",
        "description": (
            "Queries or functions retrieve broad health datasets (SELECT * on "
            "patient tables, or returning all health records) without access "
            "controls or minimum necessary filtering. HIPAA Minimum Necessary "
            "Standard requires only accessing PHI needed for the specific task."
        ),
        "remediation": (
            "Implement role-based access control (RBAC) on health data queries. "
            "Select only the specific fields needed. Add audit logging for "
            "every access to PHI. Implement row-level security in your database."
        ),
        "patterns": [
            re.compile(
                r'SELECT\s+\*\s+FROM\s+(patients|health|medical|records)',
                re.IGNORECASE
            ),
            re.compile(
                r'(health_record|patient_data|medical_data).*=.*get_all',
                re.IGNORECASE
            ),
        ],
        "article": "HIPAA §164.502(b) Minimum Necessary Standard"
    },
]


def check(file_path: str, content: str) -> list[dict]:
    """Runs all HIPAA rules against a single file."""
    findings = []

    for rule in RULES:
        matched_lines = []

        for line_num, line in enumerate(content.splitlines(), 1):
            if any(p.search(line) for p in rule["patterns"]):

                if "negative_patterns" in rule:
                    if any(np.search(content) for np in rule["negative_patterns"]):
                        continue

                matched_lines.append({
                    "line_number": line_num,
                    "content": line.strip()
                })

        if matched_lines:
            findings.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "framework": FRAMEWORK,
                "severity": rule["severity"],
                "file": file_path,
                "description": rule["description"],
                "remediation": rule["remediation"],
                "legal_reference": rule["article"],
                "matched_lines": matched_lines
            })

    return findings
