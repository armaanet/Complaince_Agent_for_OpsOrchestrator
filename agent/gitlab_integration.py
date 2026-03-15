"""
gitlab_integration.py
---------------------
Handles all communication back to GitLab:
1. Post the MR comment with compliance findings
2. Create a GitLab Issue as a formal compliance ticket
3. Set the MR label (compliance-pass / compliance-fail)

For now (pre-GitLab access), these functions are STUBS.
They print what would be sent instead of actually calling the API.

When you get GitLab access:
- Replace GITLAB_URL and GITLAB_TOKEN with real values from env vars
- The rest of the code works as-is with python-gitlab library

python-gitlab docs: https://python-gitlab.readthedocs.io/
"""

import os
import json

# These will come from GitLab CI/CD environment variables when deployed
GITLAB_URL = os.getenv("GITLAB_URL", "https://gitlab.com")
GITLAB_TOKEN = os.getenv("GITLAB_TOKEN", "")
PROJECT_ID = os.getenv("GITLAB_PROJECT_ID", "")


def post_mr_comment(mr_iid: int, comment_markdown: str, dry_run: bool = True):
    """
    Posts a Markdown comment on a GitLab Merge Request.

    Parameters:
    -----------
    mr_iid : int
        The internal ID of the MR (the !42 number, not the global ID)
    comment_markdown : str
        The Markdown text to post as a comment
    dry_run : bool
        If True (default), just prints the comment instead of posting.
        Set to False when you have real GitLab credentials.
    """

    if dry_run:
        print("\n" + "="*60)
        print(f"[DRY RUN] Would post MR comment on !{mr_iid}:")
        print("="*60)
        print(comment_markdown)
        print("="*60 + "\n")
        return {"status": "dry_run", "mr_iid": mr_iid}

    # Real implementation using python-gitlab
    # Uncomment this when you have GitLab access:
    #
    # import gitlab
    # gl = gitlab.Gitlab(GITLAB_URL, private_token=GITLAB_TOKEN)
    # project = gl.projects.get(PROJECT_ID)
    # mr = project.mergerequests.get(mr_iid)
    # note = mr.notes.create({"body": comment_markdown})
    # return {"status": "posted", "note_id": note.id}

    print("[LIVE MODE] GitLab integration not yet configured.")
    return {"status": "skipped"}


def create_compliance_issue(
    title: str,
    report_markdown: str,
    severity: str,
    mr_iid: int,
    dry_run: bool = True
):
    """
    Creates a GitLab Issue as a formal compliance ticket.

    The issue gets:
    - The 'compliance' and severity labels
    - The full audit report as the description
    - A reference back to the triggering MR

    Parameters:
    -----------
    title : str
        Issue title, e.g. "Compliance Findings — MR !42 — FAIL"
    report_markdown : str
        Full audit report text (goes in the issue body)
    severity : str
        Worst severity found: CRITICAL, HIGH, MEDIUM, LOW
    mr_iid : int
        The triggering MR's internal ID
    dry_run : bool
        If True, prints instead of creating the issue.
    """

    # Labels help compliance officers filter issues in GitLab boards
    labels = ["compliance", f"compliance::{severity.lower()}"]
    if severity in ("CRITICAL", "HIGH"):
        labels.append("needs-review")

    issue_data = {
        "title": title,
        "description": report_markdown,
        "labels": ", ".join(labels),
    }

    if dry_run:
        print("\n" + "="*60)
        print(f"[DRY RUN] Would create GitLab Issue:")
        print(f"  Title: {title}")
        print(f"  Labels: {labels}")
        print(f"  Linked to MR: !{mr_iid}")
        print("="*60 + "\n")
        return {"status": "dry_run", "issue_data": issue_data}

    # Real implementation:
    #
    # import gitlab
    # gl = gitlab.Gitlab(GITLAB_URL, private_token=GITLAB_TOKEN)
    # project = gl.projects.get(PROJECT_ID)
    # issue = project.issues.create(issue_data)
    # return {"status": "created", "issue_iid": issue.iid, "url": issue.web_url}

    print("[LIVE MODE] GitLab integration not yet configured.")
    return {"status": "skipped"}


def set_mr_label(mr_iid: int, status: str, dry_run: bool = True):
    """
    Adds a compliance status label to the MR.
    Labels: compliance::pass, compliance::fail, compliance::warning

    This lets teams filter MRs in the GitLab board by compliance status.
    """

    label = f"compliance::{status.lower()}"

    if dry_run:
        print(f"[DRY RUN] Would add label '{label}' to MR !{mr_iid}")
        return {"status": "dry_run"}

    # Real implementation:
    #
    # import gitlab
    # gl = gitlab.Gitlab(GITLAB_URL, private_token=GITLAB_TOKEN)
    # project = gl.projects.get(PROJECT_ID)
    # mr = project.mergerequests.get(mr_iid)
    # existing = mr.labels or []
    # mr.labels = list(set(existing + [label]))
    # mr.save()
    # return {"status": "labeled", "label": label}

    return {"status": "skipped"}
