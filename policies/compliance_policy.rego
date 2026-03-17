package compliance

# This file defines all compliance rules.
# Add new rules by adding new deny blocks.
# OPA evaluates ALL rules and returns every denial.

# Rule 1 — Minimum approvals
deny[msg] {
    input.approvals_count < 2
    msg := sprintf("Minimum 2 approvals required before merge. Current: %v", [input.approvals_count])
}

# Rule 2 — Test coverage threshold
deny[msg] {
    input.test_coverage < 80
    msg := sprintf("Test coverage is %v%%. Minimum required: 80%%.", [input.test_coverage])
}

# Rule 3 — Protect main/master branch
deny[msg] {
    input.target_branch == "main"
    input.approvals_count < 2
    msg := "Direct merge to main requires at least 2 approvals"
}

# Rule 4 — Security file must exist for security-labelled MRs
deny[msg] {
    "security" in input.labels
    not input.has_security_file
    msg := "MRs labelled 'security' must include an updated SECURITY.md file"
}

# Rule 5 — Strict Mode Test Coverage
deny[msg] {
    input.strict_mode == true
    input.test_coverage < 95
    msg := sprintf("STRICT MODE ENFORCED: Test coverage is %v%%. Minimum required in strict mode is 95%%.", [input.test_coverage])
}
