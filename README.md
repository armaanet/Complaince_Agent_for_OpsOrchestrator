# 📄 OpsOrchestrator — Compliance Agent

Part of the **OpsOrchestrator** system for the GitLab AI Hackathon 2026.

The Compliance Agent receives files analyzed by the Security Agent and checks them for regulatory compliance violations across **GDPR, SOC2, HIPAA, and ISO 27001**.

---

## 🔄 Where This Fits in OpsOrchestrator

```
Security Agent (SAST scan)
        ↓ passes JSON payload
Compliance Agent  ← YOU ARE HERE
        ↓ posts findings
GitLab MR Comment + GitLab Issue
        ↓
Reporting Agent (standup digest)
```

---

## 🚀 Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run against the sample security agent output
python main.py --input tests/sample_security_output.json

# Run tests
python tests/test_compliance_agent.py
# or with pytest:
python -m pytest tests/ -v
```

---

## 📁 Project Structure

```
compliance_agent/
├── main.py                          # Entry point
├── requirements.txt
├── agent/
│   ├── compliance_checker.py        # Core engine — orchestrates all rules
│   ├── reporter.py                  # Generates MR comments + audit reports
│   ├── gitlab_integration.py        # Posts to GitLab (stub until access)
│   └── rules/
│       ├── gdpr_rules.py            # GDPR — 5 rules
│       ├── soc2_rules.py            # SOC2 — 5 rules
│       ├── hipaa_rules.py           # HIPAA — 4 rules
│       ├── iso27001_rules.py        # ISO 27001 — 5 rules
│       └── __init__.py
└── tests/
    ├── test_compliance_agent.py     # 9 test cases
    └── sample_security_output.json  # Mock security agent payload
```

---

## 📥 Input Format

The agent expects a JSON payload from the Security Agent:

```json
{
  "scan_id": "scan-001",
  "triggered_by": "merge_request",
  "mr_iid": 42,
  "project_id": "my-project",
  "timestamp": "2026-03-15T10:00:00Z",
  "files": [
    {
      "path": "src/auth/login.py",
      "language": "python",
      "content": "... raw file content ..."
    }
  ],
  "security_findings": [ ]
}
```

---

## 📤 Output Format

```json
{
  "compliance_status": "FAIL",
  "frameworks_checked": ["GDPR", "SOC2", "HIPAA", "ISO27001"],
  "files_scanned": 4,
  "total_findings": 12,
  "summary": {
    "CRITICAL": 3,
    "HIGH": 5,
    "MEDIUM": 3,
    "LOW": 1
  },
  "findings": [
    {
      "rule_id": "GDPR-001",
      "rule_name": "PII Logged in Plain Text",
      "framework": "GDPR",
      "severity": "CRITICAL",
      "file": "src/auth/login.py",
      "description": "...",
      "remediation": "...",
      "legal_reference": "GDPR Article 5(1)(f), Article 32",
      "matched_lines": [
        { "line_number": 4, "content": "logging.info(f'password: {password}')" }
      ]
    }
  ]
}
```

---

## ✅ Rules Coverage

| Rule ID | Name | Framework | Severity |
|---------|------|-----------|----------|
| GDPR-001 | PII Logged in Plain Text | GDPR | CRITICAL |
| GDPR-002 | Personal Data Hardcoded | GDPR | HIGH |
| GDPR-003 | Cross-Border Data Transfer | GDPR | HIGH |
| GDPR-004 | Missing Unsubscribe Mechanism | GDPR | MEDIUM |
| GDPR-005 | Excessive Data Collection (SELECT *) | GDPR | MEDIUM |
| SOC2-001 | Hardcoded Credentials | SOC2 | CRITICAL |
| SOC2-002 | Encryption at Rest Disabled | SOC2 | CRITICAL |
| SOC2-003 | No Backup Configuration | SOC2 | HIGH |
| SOC2-004 | Database Publicly Accessible | SOC2 | CRITICAL |
| SOC2-005 | Missing Audit Logging | SOC2 | MEDIUM |
| HIPAA-001 | PHI in Logs | HIPAA | CRITICAL |
| HIPAA-002 | Health Data Hardcoded | HIPAA | CRITICAL |
| HIPAA-003 | PHI Transmitted Over HTTP | HIPAA | CRITICAL |
| HIPAA-004 | Broad Health Data Access | HIPAA | HIGH |
| ISO-001 | Weak Cryptography (MD5/SHA1/DES) | ISO27001 | HIGH |
| ISO-002 | SSL/TLS Verification Disabled | ISO27001 | CRITICAL |
| ISO-003 | Debug Mode Enabled | ISO27001 | MEDIUM |
| ISO-004 | SQL Injection Risk | ISO27001 | CRITICAL |
| ISO-005 | Hardcoded IP Addresses | ISO27001 | LOW |

---

## 🔌 GitLab Integration (When Access is Ready)

Set these environment variables in GitLab CI/CD settings:

```
GITLAB_URL=https://gitlab.com
GITLAB_TOKEN=your_personal_access_token
GITLAB_PROJECT_ID=your_project_id
```

Then run with `--live` flag to actually post:
```bash
python main.py --input security_output.json --live
```

---

## 🛣️ Suggested Next Enhancements

1. **AI-powered analysis** — Pass flagged code to Claude API for deeper context-aware reasoning (explain *why* a specific pattern is a violation in this codebase's context)
2. **Webhook server** — Add a Flask server that listens for GitLab push events directly
3. **More frameworks** — PCI-DSS (payment card industry), CCPA (California), DPDP Act (India)
4. **False positive tracking** — Allow developers to mark findings as accepted risk via GitLab comments
5. **Trend dashboard** — Track compliance score over time across MRs
6. **Language-specific rules** — Add rules specific to Java, JavaScript, Terraform etc.

---

## 👤 Author

Built by Armaan — Compliance Agent module of OpsOrchestrator  
GitLab AI Hackathon 2026
