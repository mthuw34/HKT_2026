from datetime import datetime, timezone
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from app.models import AnalyzeRequest
from app.pipeline.orchestrator import Orchestrator
from app.pipeline.llm import NullProvider
from app.pipeline.scenarios import ScenarioIndex
from app.pipeline.reports_db import ReportsDB
from app.security.auth import store
from app.security.ratelimit import limiter

@pytest.fixture
def req():
    return AnalyzeRequest(event_id=uuid4(),source="sms",sender="0901234567",sender_type="phone",text_masked="Chiều nay mẹ nấu canh chua nhé",received_at=datetime.now(timezone.utc))
@pytest.fixture
def engine(tmp_path):
    return Orchestrator(NullProvider(),ScenarioIndex(tmp_path),ReportsDB(str(tmp_path/"test.db")))
@pytest.fixture
def client(engine):
    from app.main import create_app
    store.otps.clear(); store.refresh.clear(); limiter.entries.clear()
    captured={}
    store.otp_test_hook=lambda key,otp:captured.update({key:otp})
    with TestClient(create_app(engine)) as c:
        c.captured=captured
        yield c
    store.otp_test_hook=None
@pytest.fixture
def token(client):
    key=client.post("/v1/auth/request-otp",json={"phone":"0912345678"}).json()["request_id"]
    result=client.post("/v1/auth/verify-otp",json={"request_id":key,"otp":client.captured[key],"device_id":"device"})
    return result.json()
