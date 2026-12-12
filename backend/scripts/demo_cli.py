import asyncio
import sys
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.models import AnalyzeRequest
from app.pipeline.orchestrator import analyze

if __name__=="__main__":
    req=AnalyzeRequest(event_id=uuid4(),source="shared_text",sender="demo",sender_type="unknown",text_masked=" ".join(sys.argv[1:]),received_at=datetime.now(timezone.utc))
    print(asyncio.run(analyze(req)).model_dump_json(indent=2))
