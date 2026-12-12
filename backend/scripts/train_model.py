"""Train the scam classifier and export it for the backend and the Android app.

Data (backend/data/ml/):
  hf_vn_sms_train.csv / hf_vn_sms_test.csv  real SMS, CC-BY-4.0 (trannguyenthaituan/vietnamese_sms_dataset)
  synthetic_chat.csv                         team-written chat-style messages (message,label,scenario)
Usage:  python scripts/train_model.py
"""
import csv, json, math, random, struct, sys, warnings
warnings.filterwarnings("ignore")
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
from app.ml.featurizer import DIM, VERSION, feature_indices

ML = Path(__file__).resolve().parents[1] / "data" / "ml"
OUT = ML / "model"
ANDROID = Path(__file__).resolve().parents[2] / "android" / "app" / "src" / "main" / "assets"

def read(path, text="message"):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return [(r[text], int(r["label"])) for r in csv.DictReader(f) if r.get(text)]

def matrix(texts):
    rows, cols, vals = [], [], []
    for r, t in enumerate(texts):
        idx = feature_indices(t)
        for i in idx:
            rows.append(r); cols.append(i); vals.append(1 / math.sqrt(len(idx)))
    return csr_matrix((vals, (rows, cols)), shape=(len(texts), DIM), dtype=np.float32)

def report(name, y, p, thr):
    pred = [int(x >= thr) for x in p]
    prec, rec, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if fp + tn else 0
    print(f"{name:28s} n={len(y):4d}  precision={prec:.3f} recall={rec:.3f} F1={f1:.3f} false_positive_rate={fpr:.3f}")
    return {"n": len(y), "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4), "false_positive_rate": round(fpr, 4)}

def main():
    hf_train, hf_test = read(ML / "hf_vn_sms_train.csv"), read(ML / "hf_vn_sms_test.csv")
    synth = read(ML / "synthetic_chat.csv") if (ML / "synthetic_chat.csv").exists() else []
    random.Random(42).shuffle(synth)
    cut = int(len(synth) * 0.8)
    synth_train, synth_test = synth[:cut], synth[cut:]
    train = hf_train + synth_train
    X, y = matrix([t for t, _ in train]), np.array([l for _, l in train])
    # Small held-out slice of the training data picks the decision threshold (never the test sets).
    from sklearn.model_selection import StratifiedKFold, cross_val_predict
    make = lambda: LogisticRegression(C=32.0, class_weight="balanced", max_iter=3000)
    # Threshold from 5-fold CV on TRAIN only: best F1 with false-positive rate <= 3% (wrong alarms make elders uninstall).
    cv = cross_val_predict(make(), X, y, cv=StratifiedKFold(5, shuffle=True, random_state=0), method="predict_proba")[:, 1]
    best = (0.5, -1)
    for thr in np.arange(0.30, 0.91, 0.02):
        pred = cv >= thr
        fpr = (pred & (y == 0)).sum() / max(1, (y == 0).sum())
        f1 = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)[2]
        if fpr <= 0.03 and f1 > best[1]: best = (float(round(thr, 2)), f1)
    threshold = best[0]
    print("chosen threshold", threshold)
    clf = make(); clf.fit(X, y)
    metrics = {"threshold": threshold}
    for name, data in [("HF test (real SMS)", hf_test), ("Synthetic chat held-out", synth_test)]:
        if data:
            p = clf.predict_proba(matrix([t for t, _ in data]))[:, 1]
            metrics[name] = report(name, [l for _, l in data], p, threshold)
    OUT.mkdir(parents=True, exist_ok=True)
    w = clf.coef_[0].astype("<f4")
    (OUT / "scam_model.bin").write_bytes(w.tobytes())
    meta = {"featurizer_version": VERSION, "dim": DIM, "bias": float(clf.intercept_[0]), "threshold": threshold,
            "train_size": len(train), "sources": ["trannguyenthaituan/vietnamese_sms_dataset (CC-BY-4.0)", "synthetic_chat.csv (team-written)"],
            "metrics": metrics}
    (OUT / "scam_model.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    if ANDROID.exists():
        (ANDROID / "scam_model.bin").write_bytes(w.tobytes())
        (ANDROID / "scam_model.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    # Golden vectors so the Kotlin port of the featurizer can be checked for exact equality.
    samples = ["Chiều nay mẹ nấu canh chua nhé", "Gui giup minh cai ma vua nhan duoc nhe",
               "VCB: TK cua QK bi khoa, xac thuc tai https://vietcombank.vn-gll.top/login ngay",
               "Mẹ ơi chuyển con 5 triệu vào STK 0123456789 nha 😭", "Đ/c Công An Phường: ông liên quan đường dây rửa tiền!!!",
               "Tai Khoan Moi Nhan Loc [MONEY] Luc Dang Ky. LH ebmld.kejda.me", "THÔNG BÁO KHẨN 🚨🚨 Ⓥ ｖｃｂ \u0301 thử NFD"]
    from app.ml.featurizer import normalize
    from app.ml.model import ScamModel
    model = ScamModel.load(OUT)
    vectors = [{"text": s, "normalized": normalize(s), "indices": feature_indices(s), "probability": round(model.probability(s), 6)} for s in samples]
    (ML / "featurizer_vectors.json").write_text(json.dumps(vectors, ensure_ascii=False, indent=1), encoding="utf-8")
    print("saved", OUT)

if __name__ == "__main__":
    main()
