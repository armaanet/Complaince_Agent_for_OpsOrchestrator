"""
GDPR (General Data Protection Regulation) Rules
------------------------------------------------
GDPR governs how personal data of EU citizens is collected, stored,
processed, and transferred. Violations can result in fines up to
4% of global annual revenue or €20 million (whichever is higher).

What we check:
- PII (Personally Identifiable Information) being logged
- Credentials or sensitive data hardcoded in source
- Cross-border data transfers to non-EU servers without safeguards
- Missing consent mechanisms in email/marketing code
- SQL queries that expose full user records without data minimization
"""

import re

FRAMEWORK = "GDPR"

# ── Patterns ──────────────────────────────────────────────────────────────────

# Regex patterns are just search expressions.
# re.IGNORECASE means it doesn't matter if code uses uppercase or lowercase.

RULES = [
    {
        "id": "GDPR-001",
        "name": "PII Logged in Plain Text",
        "severity": "CRITICAL",
        "description": (
            "Personal data (passwords, SSNs, emails, phone numbers) is being "
            "written to logs. This violates GDPR Article 5 (data minimization) "
            "and Article 32 (security of processing). Log files are often "
            "stored insecurely and accessible to many people."
        ),
        "remediation": (
            "Never log raw PII. Mask or hash sensitive fields before logging. "
            "Example: log user_id, not username+password together."
        ),
        "patterns": [
            # Matches: logging.info(... password ...) or print(... email ...)
            re.compile(
                r'(log|print|console\.log|logger)\s*[\.\(].*'
                r'(password|passwd|ssn|social.?security|email|phone|dob|date.of.birth)',
                re.IGNORECASE
            ),
            # Matches f-strings like f"user: {username}, pass: {password}"
            re.compile(
                r'f["\'].*\{.*(password|passwd|secret|token).*\}',
                re.IGNORECASE
            ),
        ],
        "article": "GDPR Article 5(1)(f), Article 32"
    },

    {
        "id": "GDPR-002",
        "name": "Personal Data in Source Code (Hardcoded PII)",
        "severity": "HIGH",
        "description": (
            "Actual personal data values (SSNs, real emails in non-test code, "
            "phone numbers) appear hardcoded in source. Violates GDPR Article 25 "
            "(data protection by design)."
        ),
        "remediation": (
            "Never hardcode real personal data. Use environment variables or "
            "anonymized test data in development. Use faker libraries for test data."
        ),
        "patterns": [
            # SSN pattern: 123-45-6789
            re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
            # Real-looking email in code (not in a comment or test marker)
            re.compile(r'["\'][a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}["\']'),
            # Phone numbers
            re.compile(r'\b(\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'),
        ],
        "article": "GDPR Article 25"
    },

    {
        "id": "GDPR-003",
        "name": "Cross-Border Data Transfer Without Safeguards",
        "severity": "HIGH",
        "description": (
            "Code appears to transfer data to non-EU servers (US, etc.) without "
            "implementing adequate transfer mechanisms. Violates GDPR Chapter V "
            "(transfers to third countries). This is exactly how LinkedIn got "
            "fined €310M."
        ),
        "remediation": (
            "Implement Standard Contractual Clauses (SCCs), ensure servers are "
            "in EU/EEA, or use adequacy-decision countries only. Add a comment "
            "documenting the legal basis for any cross-border transfer."
        ),
        "patterns": [
            # Matches comments/variable names mentioning US transfer
            re.compile(
                r'(transfer.*to.*us|send.*to.*us.?server|us.?endpoint|'
                r'us.?server|cross.?border|third.?country)',
                re.IGNORECASE
            ),
        ],
        "article": "GDPR Chapter V (Articles 44-49)"
    },

    {
        "id": "GDPR-004",
        "name": "Missing Unsubscribe Mechanism in Email Code",
        "severity": "MEDIUM",
        "description": (
            "Email sending code has no unsubscribe or opt-out handling. "
            "GDPR Article 21 gives individuals the right to object to processing "
            "for marketing. Email without opt-out also violates ePrivacy Directive."
        ),
        "remediation": (
            "Add unsubscribe link to all marketing emails. Check user "
            "marketing_consent flag before sending. Log consent withdrawal."
        ),
        "patterns": [
            # sendmail present but no unsubscribe in same file
            re.compile(r'sendmail|send_email|send_mail', re.IGNORECASE),
        ],
        "negative_patterns": [
            # If unsubscribe IS mentioned, it's probably fine
            re.compile(r'unsubscribe|opt.?out|consent', re.IGNORECASE)
        ],
        "article": "GDPR Article 21, ePrivacy Directive"
    },

    {
        "id": "GDPR-005",
        "name": "Excessive Data Collection (SELECT *)",
        "severity": "MEDIUM",
        "description": (
            "Using SELECT * retrieves all columns including sensitive ones, "
            "violating GDPR Article 5(1)(c) data minimization principle. "
            "Only collect the minimum data needed for the specific purpose."
        ),
        "remediation": (
            "Replace SELECT * with specific column names. Only fetch fields "
            "your code actually needs. Example: SELECT id, name FROM users."
        ),
        "patterns": [
            re.compile(r'SELECT\s+\*\s+FROM', re.IGNORECASE),
        ],
        "article": "GDPR Article 5(1)(c)"
    },
]


def check(file_path: str, content: str) -> list[dict]:
    """
    Runs all GDPR rules against a single file's content.
    Returns a list of findings (violations found).

    Parameters:
    - file_path: the path of the file (e.g. "src/auth/login.py")
    - content: the raw text content of the file

    Returns:
    - list of finding dicts, empty if no violations
    """
    findings = []

    for rule in RULES:
        matched_lines = []

        # Go through each line with its line number
        # enumerate(content.splitlines(), 1) gives (line_number, line_text)
        # starting from line 1 (not 0)
        for line_num, line in enumerate(content.splitlines(), 1):

            # Check if any pattern in this rule matches this line
            pattern_matched = any(
                p.search(line) for p in rule["patterns"]
            )

            if not pattern_matched:
                continue

            # If the rule has negative_patterns (things that make it OK),
            # check the whole file for them — if present, skip this rule
            if "negative_patterns" in rule:
                file_ok = any(
                    np.search(content)
                    for np in rule["negative_patterns"]
                )
                if file_ok:
                    continue

            matched_lines.append({
                "line_number": line_num,
                "content": line.strip()
            })

        # Only add a finding if at least one line matched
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
