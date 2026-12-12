import re
from third_party.phishfinder.scorer import analyze as phishfinder_analyze
URL_PATTERN = re.compile(r"https?://[^\s<>\"\[\]]+|(?<![\w@])(?:[a-z0-9\u0080-\uffff][a-z0-9\u0080-\uffff-]{0,62}\.)+[a-z]{2,63}(?::\d{1,5})?(?:[/\?#][^\s<>\"\[\]]*)?", re.I)
from functools import lru_cache
from pathlib import Path
import json

@lru_cache(maxsize=1)
def trusted_suffixes() -> tuple[str, ...]:
    data = Path(__file__).resolve().parents[2] / "data"
    lines = (data / "trusted_domains.txt").read_text(encoding="utf-8").splitlines()
    own = [l.strip().lower() for l in lines if l.strip() and not l.startswith("#")]
    brands = json.loads((Path(__file__).resolve().parents[2] / "third_party/phishfinder/data/brands.json").read_text(encoding="utf-8"))
    return tuple(sorted(set(own) | {d.lower() for b in brands.values() for d in b["official"]}))

def is_trusted_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in trusted_suffixes())

def extract_urls(text):
    return list(dict.fromkeys(m[0].rstrip(".,;:!?)}") for m in URL_PATTERN.finditer(text)))[:50]
def translate_reason(reason):
    rule=reason.get("rule", "")
    if rule == "check_lookalike":
        return f"Tên miền giả dạng {reason.get('params', {}).get('brand', 'thương hiệu quen thuộc')}"
    return {"check_blacklist":"Đường dẫn nằm trong danh sách lừa đảo", "check_ip_host":"Đường dẫn dùng địa chỉ IP thay tên miền", "check_no_https":"Đường dẫn không dùng HTTPS", "check_suspicious_tld":"Đuôi tên miền thường bị lợi dụng", "check_keywords":"Đường dẫn dụ đăng nhập hoặc xác thực", "check_at_symbol":"Đường dẫn che giấu địa chỉ thật"}.get(rule,"Đường dẫn có cấu trúc đáng ngờ")
def check_urls(text):
    results=[]
    for url in extract_urls(text):
        try:
            result=phishfinder_analyze(url)
            result["reasons_vi"]=[translate_reason(r) for r in result.get("reasons",[])]
            if is_trusted_host(result.get("domain","")) and not any(r["rule"] in ("check_blacklist","check_at_symbol") for r in result.get("reasons",[])):
                # Official domain (telco/government/bank): a plain http link or a login path there is not phishing.
                result.update(level="likely_safe",score=0,reasons=[],reasons_vi=[],official=True)
            result["hard_red"]=any(r["rule"]=="check_blacklist" or (r["rule"]=="check_lookalike" and result.get("level")=="dangerous") for r in result.get("reasons",[]))
            results.append(result)
        except Exception:
            return {"results":results,"score":None,"hard_red":any(r["hard_red"] for r in results),"unavailable":True}
    return {"results":results,"score":max((r.get("score",0) for r in results),default=None),"hard_red":any(r["hard_red"] for r in results),"unavailable":False}
