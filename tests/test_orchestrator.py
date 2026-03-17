import pytest
from unittest.mock import patch, MagicMock
from app.orchestrator.orchestrator import process_job

@pytest.mark.asyncio
async def test_process_job_calls_scanners_and_audit():
    payload = {
        "project": {"id": 1},
        "object_attributes": {"iid": 123, "source_branch": "feature/branch"}
    }
    
    with patch("app.orchestrator.orchestrator.gl") as mock_gl:
        mock_project = mock_gl.projects.get.return_value
        mock_mr = mock_project.mergerequests.get.return_value
        mock_mr.diffs.list.return_value = []
        
        with patch("app.orchestrator.orchestrator.asyncio.gather") as mock_gather:
            mock_gather.return_value = ([], [], [], [])
            
            with patch("app.orchestrator.orchestrator.write_audit_log") as mock_audit:
                await process_job(payload)
                
                assert mock_gather.called
                assert mock_audit.call_count >= 2  # SCAN_STARTED and SCAN_COMPLETE at least
