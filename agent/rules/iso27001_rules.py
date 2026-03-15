"""
ISO 27001 Rules
---------------
ISO 27001 is an international standard for Information Security
Management Systems (ISMS). Unlike GDPR/HIPAA, it's not legally
mandatory but is widely required by enterprise clients as a
prerequisite for vendor selection (especially in EU/UK markets).

It's organized into Annex A controls. Key technical controls:
- A.9  — Access control
- A.10 — Cryptography
- A.12 — Operations security (logging, monitoring, vulnerability mgmt)
- A.13 — Communications security (network controls)
- A.14 — System acquisition, development, and maintenance

What we check:
- Use of weak/deprecated cryptography (MD5, SHA1, DES)
- Hardcoded IPs/credentials in infrastructure code
- Disabled TLS/SSL verification (dangerous!)
- Missing input validation (leads to injection attacks)
- Debug mode enabled in production code
"""

import re

FRAMEWORK = "ISO27001"

RULES = [
    {
        "id": "ISO-001",
        "name": "Weak or Deprecated Cryptography",
        "severity": "HIGH",
        "description": (
            "Code uses cryptographic algorithms that are considered broken or "
            "weak: MD5 (broken since 2004), SHA1 (broken since 2017), DES "
            "(broken in 1999). ISO 27001 Annex A.10.1 requires use of strong, "
            "approved cryptographic algorithms. These weak algorithms can be "
            "cracked and must not be used for security-sensitive operations."
        ),
        "remediation": (
            "Replace MD5/SHA1 with SHA-256 or SHA-3. "
            "Replace DES/3DES with AES-256. "
            "For password hashing specifically, use bcrypt, argon2, or scrypt — "
            "NOT SHA-256 (which is too fast for passwords). "
            "In Python: use hashlib.sha256() or the bcrypt library."
        ),
        "patterns": [
            re.compile(r'\bmd5\b', re.IGNORECASE),
            re.compile(r'\bsha1\b', re.IGNORECASE),
            re.compile(r'\bdes\b.*encrypt', re.IGNORECASE),
            re.compile(r'hashlib\.(md5|sha1)\s*\(', re.IGNORECASE),
            re.compile(r'Cipher\.DES|DES\.new', re.IGNORECASE),
        ],
        "article": "ISO 27001 Annex A.10.1"
    },

    {
        "id": "ISO-002",
        "name": "SSL/TLS Verification Disabled",
        "severity": "CRITICAL",
        "description": (
            "SSL certificate verification is explicitly disabled (verify=False). "
            "This makes HTTPS connections completely insecure — equivalent to "
            "using HTTP. It disables the entire purpose of HTTPS (verifying "
            "you're talking to the right server). ISO 27001 A.13.1 requires "
            "secure network communications."
        ),
        "remediation": (
            "Never use verify=False in production. If you have a self-signed "
            "certificate, add it to the trusted CA bundle instead: "
            "requests.get(url, verify='/path/to/cert.pem'). "
            "If this is for development only, wrap it in an env check: "
            "verify = os.getenv('ENV') != 'development'."
        ),
        "patterns": [
            re.compile(r'verify\s*=\s*False', re.IGNORECASE),
            re.compile(r'ssl_verify\s*=\s*False', re.IGNORECASE),
            re.compile(r'VERIFY_SSL\s*=\s*False', re.IGNORECASE),
            # Node.js / curl equivalents
            re.compile(r'rejectUnauthorized\s*:\s*false', re.IGNORECASE),
            re.compile(r'insecure\s*=\s*true', re.IGNORECASE),
        ],
        "article": "ISO 27001 Annex A.13.1"
    },

    {
        "id": "ISO-003",
        "name": "Debug Mode Enabled (Production Risk)",
        "severity": "MEDIUM",
        "description": (
            "Debug mode or verbose error output is enabled. In production, "
            "debug mode exposes stack traces, internal paths, environment "
            "variables, and configuration details to end users. This is an "
            "information disclosure vulnerability. ISO 27001 A.14.2 requires "
            "secure development practices."
        ),
        "remediation": (
            "Set DEBUG=False in production settings. Use environment-based "
            "configuration: DEBUG = os.getenv('DEBUG', 'False') == 'True'. "
            "Return generic error messages to users; log detailed errors "
            "server-side only. Configure proper error handlers in your framework."
        ),
        "patterns": [
            # DEBUG = True in settings files
            re.compile(r'\bDEBUG\s*=\s*True\b'),
            # app.run(debug=True) — Flask style
            re.compile(r'\.run\s*\(.*debug\s*=\s*True', re.IGNORECASE),
            # NODE_ENV not production
            re.compile(r'NODE_ENV\s*=\s*["\']development["\']'),
        ],
        "article": "ISO 27001 Annex A.14.2"
    },

    {
        "id": "ISO-004",
        "name": "SQL Injection Risk (String Formatting in Queries)",
        "severity": "CRITICAL",
        "description": (
            "SQL queries are built using string formatting (f-strings, % format, "
            ".format()) with user-controlled values. This is the classic SQL "
            "injection vulnerability — an attacker can manipulate the query to "
            "dump, modify, or delete your entire database. ISO 27001 A.14.2.5 "
            "requires input validation and secure coding practices."
        ),
        "remediation": (
            "Use parameterized queries (prepared statements). Never format "
            "SQL strings with user input directly. "
            "Wrong:  f'SELECT * FROM users WHERE id = {user_id}' "
            "Right:  cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,)) "
            "Use an ORM (SQLAlchemy, Django ORM) which handles this automatically."
        ),
        "patterns": [
            # f-string SQL
            re.compile(
                r'f["\'].*SELECT.*\{.*\}',
                re.IGNORECASE
            ),
            # % formatting in SQL
            re.compile(
                r'["\'].*SELECT.*["\'].*%\s*\(',
                re.IGNORECASE
            ),
            # .format() in SQL string
            re.compile(
                r'["\'].*SELECT.*["\']\.format\(',
                re.IGNORECASE
            ),
        ],
        "article": "ISO 27001 Annex A.14.2.5"
    },

    {
        "id": "ISO-005",
        "name": "Hardcoded IP Addresses in Infrastructure",
        "severity": "LOW",
        "description": (
            "IP addresses are hardcoded in configuration or code. This creates "
            "operational fragility (IPs change) and security risk (reveals "
            "internal network topology). ISO 27001 A.12.6 recommends proper "
            "configuration management."
        ),
        "remediation": (
            "Use DNS names or service discovery instead of hardcoded IPs. "
            "Store IPs in environment variables or configuration management. "
            "Internal IPs (10.x, 192.168.x, 172.16.x) in source are especially "
            "risky as they reveal your internal network layout."
        ),
        "patterns": [
            # Private IP ranges hardcoded
            re.compile(r'\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b'),
        ],
        "article": "ISO 27001 Annex A.12.6"
    },
]


def check(file_path: str, content: str) -> list[dict]:
    """Runs all ISO 27001 rules against a single file."""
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
