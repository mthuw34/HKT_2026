import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from app.config import settings
from app.security.crypto import indicator_hash
class ReportsDB:
    def __init__(self,path=None):
        self.path=path or settings.db_path
        Path(self.path).parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS indicators (hash TEXT PRIMARY KEY, type TEXT, report_count INT, last_seen TEXT)")
    def connect(self):
        return sqlite3.connect(self.path,timeout=5)
    def lookup(self,indicators):
        counts=[]; evidence=[]
        with self.connect() as conn:
            for item in indicators:
                row=conn.execute("SELECT report_count FROM indicators WHERE hash=? AND type=?",(indicator_hash(item["value"],item["type"]),item["type"])).fetchone()
                count=row[0] if row else 0
                counts.append(count)
                if count:
                    evidence.append({**item,"finding":f"Chỉ số đã được báo cáo {count} lần"})
        return {"score":min(100,max(counts)*20) if counts else None,"evidence":evidence}
    def add_reports(self,indicators):
        unique={(i["type"],indicator_hash(i["value"],i["type"])) for i in indicators}
        with self.connect() as conn:
            for kind,digest in unique:
                conn.execute("INSERT INTO indicators VALUES (?, ?, 1, ?) ON CONFLICT(hash) DO UPDATE SET report_count=report_count+1, last_seen=excluded.last_seen",(digest,kind,datetime.now(timezone.utc).isoformat()))
        return len(unique)
def lookup(indicators):
    return ReportsDB().lookup(indicators)
def add_reports(indicators):
    return ReportsDB().add_reports(indicators)
