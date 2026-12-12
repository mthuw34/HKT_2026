import re
from app.config import settings
from app.text_utils import normalize_text
from app.guard.injection import detect_high_risk_signals, detect_prompt_injection_signals

def score_risk(req,text,url,reports,matches,llm=None,llm_failed=False):
    normalized=normalize_text(text)
    risks=detect_high_risk_signals(text)
    injection=detect_prompt_injection_signals(text)
    asks_money=bool(re.search(r"chuyen khoan|chuyen tien|chuyen giup|chuyen gap|chuyen tam|gui tien|nop tien|dong phi|phi giu cho|muon tien|vay tien|vay tam|\d+ ?(trieu|tr|k|nghin|ngan)\b|send money|transfer money|pay now",normalized)) or bool(llm and llm["asks_money"])
    secret=bool(re.search(r"(?:gui|cung cap|nhap|doc|cho|chia se|yeu cau|xin|send|provide|enter|share|give me|tell me).{0,45}(?:otp|mat khau|password|verification code)|gui ma giup|(?:gui|doc|chup|cho|nhan) (?:giup|ho|lai)?.{0,25}\bma\b.{0,20}(?:vua|nhan|gui ve|xac nhan|kich hoat|dang nhap)|ma xac nhan|ma kich hoat",normalized)) or bool(llm and llm["asks_otp_password"])
    authority=bool(re.search(r"cong an|toa an|vien kiem sat|co quan nha nuoc|police|government|duong day rua tien",normalized)) or bool(llm and llm["impersonates_authority"])
    account=bool(re.search(r"\b(stk|so tai khoan|so tk)\b|\b\d{9,14}\b",normalized))
    refuses_call=bool(re.search(r"khong nghe may|khong nghe duoc|dang hop|khong goi duoc|mang yeu",normalized)) or (req.sender_in_contacts and req.contact_signals.refuses_call)
    hacked=req.sender_in_contacts and asks_money and req.contact_signals.account_name_mismatch
    hard_reasons=[]
    if url.get("hard_red"): hard_reasons.append("Đường dẫn giả mạo hoặc đã bị ghi nhận lừa đảo")
    if secret: hard_reasons.append("Tin nhắn yêu cầu cung cấp mã OTP hoặc mật khẩu")
    if authority and asks_money: hard_reasons.append("Giả danh cơ quan nhà nước để yêu cầu tiền")
    if injection: hard_reasons.extend(injection)
    if hacked: hard_reasons.insert(0,"Tài khoản người thân có thể bị chiếm đoạt; tên chủ tài khoản nhận tiền không khớp")
    if hard_reasons:
        return {"score":100,"level":"RED","reasons":hard_reasons[:3],"hacked_contact_suspected":bool(hacked or (llm and llm["hacked_contact_suspected"]))}
    # Saturating BM25 normalization independent of corpus size; keyword risk supplies a floor.
    bm25=100*matches[0][1]/(matches[0][1]+4) if matches else 0
    # Without an LLM, keyword overlap alone is weak evidence: concrete signals carry the score.
    signals=[]
    if asks_money: signals.append("Yêu cầu chuyển tiền hoặc mượn tiền")
    if account: signals.append("Có số tài khoản nhận tiền trong tin nhắn")
    if refuses_call: signals.append("Né tránh gọi điện để xác minh")
    heuristic=min(100,.4*bm25+30*len(risks)+25*asks_money+15*account+15*refuses_call)
    scenario_score=llm["scenario_llm_score"] if llm else heuristic
    c=req.contact_signals
    contact=100*min(1,.4*c.style_deviation+.15*c.unusual_hour+.3*c.account_name_mismatch+.15*c.refuses_call) if req.sender_in_contacts else None
    branches=[(.35,url.get("score")),(.40,scenario_score),(.15,reports.get("score")),(.10,contact)]
    present=[(w,s) for w,s in branches if s is not None]
    score=round(sum(w*s for w,s in present)/sum(w for w,s in present))
    level="GREEN" if score<=settings.green_max else "YELLOW" if score<=settings.yellow_max else "RED"
    url_flag=any(r.get("reasons") for r in url.get("results",[]))
    if (risks or llm_failed or (asks_money and account) or url_flag) and level=="GREEN":
        level="YELLOW"; score=max(score,settings.green_max+1)
    return {"score":score,"level":level,"reasons":(list(dict.fromkeys(risks+[x for x in signals if not any(x.startswith(r) or r.startswith(x[:18]) for r in risks)])) or (llm or {}).get("reasons") or ["Chưa phát hiện dấu hiệu rõ ràng qua các kiểm tra hiện có"])[:3],"hacked_contact_suspected":bool(llm and llm["hacked_contact_suspected"])}
