"""Compare rules-only, model-only and rules+model on held-out data.
Usage: python scripts/evaluate.py   (writes data/ml/evaluation.md)"""
import asyncio, sys, random, warnings
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import logging; logging.disable(logging.CRITICAL)
from app.models import AnalyzeRequest
from app.pipeline.orchestrator import Orchestrator
from app.pipeline.llm import NullProvider
from app.pipeline.reports_db import ReportsDB
from app.ml.model import get_model
from scripts.train_model import read, ML

def metrics(y, pred):
    tp=sum(a and b for a,b in zip(y,pred)); fp=sum((not a) and b for a,b in zip(y,pred))
    fn=sum(a and not b for a,b in zip(y,pred)); tn=len(y)-tp-fp-fn
    p=tp/(tp+fp) if tp+fp else 0; r=tp/(tp+fn) if tp+fn else 0
    return p, r, (2*p*r/(p+r) if p+r else 0), fp/(fp+tn) if fp+tn else 0

def run(data, use_ml, tmp):
    eng=Orchestrator(NullProvider(), db=ReportsDB(str(tmp)), use_ml=use_ml)
    out=[]
    for text,_ in data:
        req=AnalyzeRequest(event_id=uuid4(),source="sms",sender="x",sender_type="unknown",text_masked=text,received_at=datetime.now(timezone.utc))
        out.append(asyncio.run(eng.analyze(req)).level)
    return out

def main():
    test=read(ML/"hf_vn_sms_test.csv")
    synth=read(ML/"synthetic_chat.csv"); random.Random(42).shuffle(synth); synth=synth[int(len(synth)*.8):]
    model=get_model(); import tempfile; tmp=Path(tempfile.gettempdir())/"familyshield_eval.db"
    lines=["# Đánh giá mô hình phát hiện lừa đảo","",
           "Tích cực = hệ thống cảnh báo (🔴 hoặc 🟡). Dữ liệu kiểm thử **không dùng khi huấn luyện**.","",
           "| Bộ kiểm thử | Phương pháp | Precision | Recall (bắt được) | F1 | Báo nhầm (FPR) |","|---|---|---|---|---|---|"]
    for name,data in [("SMS thật (HF test, 597 tin)",test),("Chat tổng hợp (held-out, 208 tin)",synth)]:
        y=[l==1 for _,l in data]
        rows={"Chỉ luật":[lv!="GREEN" for lv in run(data,False,tmp)],
              "Chỉ mô hình AI":[model.probability(t)>=model.threshold for t,_ in data],
              "Luật + AI (hiện tại)":[lv!="GREEN" for lv in run(data,True,tmp)]}
        for k,pred in rows.items():
            p,r,f,fpr=metrics(y,pred)
            lines.append(f"| {name} | {k} | {p:.1%} | {r:.1%} | {f:.1%} | {fpr:.1%} |")
            print(f"{name:34s} {k:22s} P={p:.3f} R={r:.3f} F1={f:.3f} FPR={fpr:.3f}")
    try: tmp.unlink(missing_ok=True)
    except PermissionError: pass
    lines+=["","Mốc so sánh: hệ thống luật ban đầu (trước khi có mô hình) đo trên cùng bộ SMS thật: recall 65.8%, báo nhầm 68.6%.",
            "Một số tin bị tính là 'báo nhầm' thực ra là lừa đảo bị gắn nhãn sai trong dữ liệu gốc (ví dụ link vletcombank.com).","","Nguồn dữ liệu: `trannguyenthaituan/vietnamese_sms_dataset` (CC-BY-4.0) và `synthetic_chat.csv` do đội tự viết.",
            "Lưu ý: bộ chat tổng hợp do đội tự viết nên con số trên bộ này chỉ mang tính tham khảo; con số đáng tin là trên SMS thật."]
    (ML/"evaluation.md").write_text("\n".join(lines),encoding="utf-8")

if __name__=="__main__": main()
