import re
from third_party.phishfinder.scorer import analyze as phishfinder_analyze
URL_PATTERN = re.compile(r"https?://[^\s<>\"\[\]]+|(?<![\w@])(?:[a-z0-9\u0080-\uffff][a-z0-9\u0080-\uffff-]{0,62}\.)+[a-z]{2,63}(?::\d{1,5})?(?:[/\?#][^\s<>\"\[\]]*)?", re.I)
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
            result["hard_red"]=any(r["rule"]=="check_blacklist" or (r["rule"]=="check_lookalike" and result.get("level")=="dangerous") for r in result.get("reasons",[]))
            results.append(result)
        except Exception:
            return {"results":results,"score":None,"hard_red":any(r["hard_red"] for r in results),"unavailable":True}
    return {"results":results,"score":max((r.get("score",0) for r in results),default=None),"hard_red":any(r["hard_red"] for r in results),"unavailable":False}
