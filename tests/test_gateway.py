import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.gateway.webhook import _validate_hmac
import hashlib
import hmac
import os
import json
from unittest.mock import patch

client = TestClient(app)

def test_hmac_valid():
    secret = b"test-secret"
    body = b'{"test": "data"}'
    with patch("app.gateway.webhook.WEBHOOK_SECRET", secret):
        token = hmac.new(secret, body, hashlib.sha256).hexdigest()
        assert _validate_hmac(body, token) == True
        
def test_hmac_invalid():
    secret = b"test-secret"
    body = b'{"test": "data"}'
    with patch("app.gateway.webhook.WEBHOOK_SECRET", secret):
        assert _validate_hmac(body, "invalid-token") == False

@pytest.mark.asyncio
async def test_dedup_works():
    with patch("app.gateway.dedup.get_redis") as mock_get_redis:
        mock_redis = mock_get_redis.return_value
        mock_redis.set.return_value = None  # None means key already existed -> duplicate
        
        from app.gateway.dedup import is_duplicate
        result = await is_duplicate("test-event-id")
        assert result == True
        
        mock_redis.set.return_value = True  # True means key was set -> not duplicate
        result2 = await is_duplicate("test-event-id-2")
        assert result2 == False
