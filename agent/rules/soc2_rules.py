"""
SOC2 (Service Organization Control 2) Rules
--------------------------------------------
SOC2 is a security standard by AICPA (American Institute of CPAs).
It's based on 5 Trust Service Criteria (TSC):
  - Security       (CC series) — most commonly required
  - Availability   (A series)
  - Processing Integrity
  - Confidentiality
  - Privacy

Companies handling customer data (SaaS, cloud) are typically asked
by enterprise clients to provide a SOC2 report before signing contracts.

What we check:
- Hardcoded secrets / credentials (violates CC6 - Logical Access)
- Disabled encryption at rest (violates CC6, CC9)
- Missing backup configuration (violates A1 - Availability)
- Public database exposure (violates CC6)
- Hardcoded API keys in source (violates CC6)
"""

import re

FRAMEWORK = "SOC2"

RULES = [
    {
        "id": "SOC2-001",
        "name": "Hardcoded Credentials in Source Code",
        "severity": "CRITICAL",
        "description": (
            "Passwords, tokens, or secrets are hardcoded directly in source code. "
            "This violates SOC2 CC6.1 (logical access controls) and CC6.6 "
            "(transmission of data). Hardcoded secrets end up in version control "
            "history where they're visible to anyone with repo access — forever."
        ),
        "remediation": (
            "Move all secrets to environment variables or a secrets manager "
            "(AWS Secrets Manager, HashiCorp Vault, GitLab CI/CD variables). "
            "Use os.environ.get('SECRET_NAME') in Python. "
            "Rotate any secret that was already committed immediately."
        ),
        "patterns": [
            # password = "something" or PASSWORD = 'something'
            re.compile(
                r'(password|passwd|secret|api.?key|token|private.?key)\s*=\s*["\'][^"\']{4,}["\']',
                re.IGNORECASE
            ),
            # AWS/API key patterns: sk-xxxx, AKIA..., etc.
            re.compile(r'(sk-[a-zA-Z0-9]{20,}|AKIA[A-Z0-9]{16})', re.IGNORECASE),
        ],
        "article": "SOC2 CC6.1, CC6.6"
    },

    {
        "id": "SOC2-002",
        "name": "Encryption at Rest Disabled",
        "severity": "CRITICAL",
        "description": (
            "Infrastructure configuration has encryption at rest explicitly "
            "disabled or not enabled. SOC2 CC6.7 requires data to be encrypted "
            "at rest. Unencrypted databases are a major audit failure point."
        ),
        "remediation": (
            "Set storage_encrypted = true in your Terraform/CloudFormation. "
            "For AWS RDS, enable encryption at creation (cannot be enabled "
            "on existing unencrypted instances — you must create a new one). "
            "For S3, enable server-side encryption (SSE-S3 or SSE-KMS)."
        ),
        "patterns": [
            # Terraform: storage_encrypted = false
            re.compile(r'storage_encrypted\s*=\s*false', re.IGNORECASE),
            # encrypted = false
            re.compile(r'\bencrypted\s*=\s*false\b', re.IGNORECASE),
            # enable_encryption = false
            re.compile(r'enable_encryption\s*=\s*false', re.IGNORECASE),
        ],
        "article": "SOC2 CC6.7, CC9.1"
    },

    {
        "id": "SOC2-003",
        "name": "No Backup Configuration (Zero Retention)",
        "severity": "HIGH",
        "description": (
            "Database or storage backup retention is set to 0, meaning no "
            "automatic backups. SOC2 Availability criteria (A1.2) requires "
            "backup and recovery procedures. This is also a business risk — "
            "data loss with no recovery path."
        ),
        "remediation": (
            "Set backup_retention_period to minimum 7 days for production. "
            "30 days is common for SOC2 compliance. "
            "Also configure point-in-time recovery (PITR) where available."
        ),
        "patterns": [
            re.compile(r'backup_retention_period\s*=\s*0', re.IGNORECASE),
            re.compile(r'backup_enabled\s*=\s*false', re.IGNORECASE),
            re.compile(r'retention.?days\s*=\s*0', re.IGNORECASE),
        ],
        "article": "SOC2 A1.2"
    },

    {
        "id": "SOC2-004",
        "name": "Database Publicly Accessible",
        "severity": "CRITICAL",
        "description": (
            "Database is configured to be publicly accessible from the internet. "
            "SOC2 CC6.6 requires network access controls. A publicly accessible "
            "database is one of the most common causes of data breaches."
        ),
        "remediation": (
            "Set publicly_accessible = false. Place your database in a private "
            "subnet inside a VPC. Only allow access from your application servers "
            "via security group rules — never from the public internet."
        ),
        "patterns": [
            re.compile(r'publicly_accessible\s*=\s*true', re.IGNORECASE),
            re.compile(r'public.?access\s*=\s*true', re.IGNORECASE),
        ],
        "article": "SOC2 CC6.6"
    },

    {
        "id": "SOC2-005",
        "name": "Missing Audit Logging",
        "severity": "MEDIUM",
        "description": (
            "Critical operations (login, data access, admin actions) are performed "
            "without audit logging. SOC2 CC7.2 requires logging and monitoring of "
            "system activity. Without logs, you cannot detect or investigate incidents."
        ),
        "remediation": (
            "Add structured audit logs for: authentication events, data access, "
            "privilege escalation, configuration changes. Use a logging library "
            "that writes to a centralized, tamper-evident log store (not just stdout)."
        ),
        "patterns": [
            # Login functions without any logging nearby
            re.compile(r'def\s+(login|authenticate|sign.?in)', re.IGNORECASE),
            re.compile(r'def\s+(delete|drop|truncate|destroy)', re.IGNORECASE),
        ],
        "negative_patterns": [
            re.compile(r'(audit|log|logger|logging)', re.IGNORECASE)
        ],
        "article": "SOC2 CC7.2"
    },
]


def check(file_path: str, content: str) -> list[dict]:
    """
    Runs all SOC2 rules against a single file.
    Same logic as GDPR checker — pattern match line by line.
    """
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
