import pytest
from app.models.schemas import Violation
from app.scanners.secret_scanner import scan_secrets
from app.scanners.pii_scanner import scan_pii
from app.scanners.license_scanner import scan_licenses
from app.scanners.policy_engine import check_policy
from unittest.mock import patch, MagicMock
from collections import namedtuple

@pytest.mark.asyncio
async def test_secret_scanner():
    diffs = [{"new_path": "test.py", "diff": "+++ b/test.py\n+password = 'supersecretpassword123'"}]
    violations = await scan_secrets(diffs)
    assert len(violations) > 0
    assert violations[0].type == "secret_leak"

@pytest.mark.asyncio
async def test_pii_scanner():
    diffs = [{"new_path": "test.txt", "diff": "+++ b/test.txt\n+email: test.user@example.com"}]
    with patch("app.scanners.pii_scanner._get_analyzer") as mock_analyzer:
        mock_instance = mock_analyzer.return_value
        MockResult = namedtuple("MockResult", ["score", "entity_type"])
        mock_instance.analyze.return_value = [MockResult(score=0.9, entity_type="EMAIL_ADDRESS")]
        
        violations = await scan_pii(diffs)
        assert len(violations) > 0
        assert violations[0].type == "pii_exposure"

@pytest.mark.asyncio
async def test_license_scanner():
    with patch("subprocess.run") as mock_run:
        mock_run.return_value.stdout = '[{"Name": "bad-pkg", "License": "GPL-3.0"}]'
        violations = await scan_licenses(None, None)
        assert len(violations) > 0
        assert violations[0].type == "license_conflict"

@pytest.mark.asyncio
async def test_policy_engine():
    mock_mr = MagicMock()
    mock_mr.attributes = {
        "approved_by": [],
        "diff_stats": {"coverage": 50},
        "target_branch": "main",
        "labels": []
    }
    with patch("httpx.AsyncClient.post") as mock_post:
        mock_resp = mock_post.return_value.__aenter__.return_value
        mock_resp.json.return_value = {"result": ["Minimum 2 approvals required"]}
        violations = await check_policy(mock_mr)
        assert len(violations) > 0
        assert violations[0].type == "policy_violation"
