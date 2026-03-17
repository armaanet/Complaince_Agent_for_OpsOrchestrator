import asyncio
import os
from app.scanners.ai_compliance_scanner import scan_ai_policies
from app.scanners.secret_scanner import scan_secrets

async def verify():
    print("--- Testing Custom Secret Pattern ---")
    os.environ["CUSTOM_SECRET_PATTERNS"] = '[{"pattern": "test-key-[A-Z]+", "label": "Custom DB Key"}]'
    mock_diffs = [{"new_path": "config.py", "diff": "@@ -0,0 +1,2 @@\n+ db_key = 'test-key-ABCDEF'"}]
    secrets = await scan_secrets(mock_diffs)
    for s in secrets:
        print(f"[{s.severity}] {s.type} in {s.file}: {s.detail}")
        
    print("\n--- Testing AI Compliance Scanner ---")
    os.environ["CUSTOM_POLICIES"] = "1. No raw SQL queries."
    os.environ["AI_MODEL"] = "fake-model"
    os.environ["AI_API_KEY"] = "fake-key"
    
    sql_diffs = [{"new_path": "db.py", "diff": "@@ -0,0 +1,2 @@\n+ cursor.execute('SELECT * FROM users')"}]
    
    try:
        from unittest.mock import patch
        import litellm
        from types import SimpleNamespace
        
        # Mocking LiteLLM response
        async def mock_acompletion(*args, **kwargs):
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="**VIOLATION** Raw SQL queries are not allowed."))]
            )
            
        with patch("litellm.acompletion", new=mock_acompletion):
            ai_results = await scan_ai_policies(sql_diffs)
            for r in ai_results:
                print(f"[{r.severity}] {r.file}: {r.detail}")
    except Exception as e:
        print(f"Error during AI scan: {e}")

if __name__ == "__main__":
    asyncio.run(verify())
