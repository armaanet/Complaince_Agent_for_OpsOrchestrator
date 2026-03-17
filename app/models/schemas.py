from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class Violation(BaseModel):
    type: str                        # secret_leak | pii_exposure | license_conflict | policy_violation
    severity: str                    # critical | high | medium | low
    file: Optional[str] = None
    line: Optional[str] = None
    line_number: Optional[int] = None
    detail: str
    entity_type: Optional[str] = None  # for PII violations


class Fix(BaseModel):
    violation: Violation
    diff: str
    explanation: str
    impact: str


class MRJob(BaseModel):
    project_id: int
    mr_iid: int
    source_branch: str
    target_branch: str
    author: str
    iteration: int = 0


class AuditEntry(BaseModel):
    mr_iid: int
    action: str
    actor: str = "compliance-agent"
    payload: dict
    timestamp: Optional[datetime] = None
