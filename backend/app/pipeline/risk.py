import re
from app.config import settings
from app.text_utils import normalize_text
from app.guard.injection import detect_high_risk_signals, detect_prompt_injection_signals

import os
ML_WEIGHT=float(os.environ.get("ML_WEIGHT","0.85"))

def score_risk(req,text,url,reports,matches,llm=None,llm_failed=False,ml=None,ml_threshold=0.56):
    normalized=normalize_text(text)
    risks=detect_high_risk_signals(text)
    injection=detect_prompt_injection_signals(text)
    no_neg=re.sub(r"(?:khong|dung|tuyet doi khong|khong duoc|khong bao gio|never|do not|don't)\s+(?:\w+\s+){0,3}?(?:cung cap|chia se|gui|nhap|doc|tiet lo|chuyen tien|chuyen khoan|provide|share|send|give)\b[^.!?\n]{0,60}","",normalized)
    asks_money=bool(re.search(r"chuyen khoan|chuyen tien|chuyen giup|chuyen gap|chuyen tam|gui tien|nop tien|dong phi|phi giu cho|muon tien|vay tien|vay tam|\d+ ?(trieu|tr|k|nghin|ngan)\b|send money|transfer money|pay now",no_neg)) or bool(llm and llm["asks_money"])
    # Genuine OTP SMS warn "do not give this code to anyone"; scammers never say that.
    otp_warning=bool(re.search(r"cho bat ky ai|ke ca nhan vien|bat ky ai|anyone|khong ai|neu cung cap|se mat tien|duoc hieu",normalized))
    bulletin=bool(re.search(r"tinh trang (?:lua dao|gia mao|toi pham)|thu doan|khuyen cao|nang cao canh giac|mao danh|gia mao (?:luc luong|co quan|website|trang)",normalized))
    secret=not otp_warning and not bulletin and bool(re.search(r"(?:gui|cung cap|doc|cho|chia se|yeu cau|xin|send|provide|share|give me|tell me).{0,45}(?:otp|mat khau|password|verification code)|gui ma giup|(?:gui|doc|chup|cho|nhan) (?:giup|ho|lai)?.{0,25}\bma\b.{0,20}(?:vua|nhan|gui ve|xac nhan|kich hoat|dang nhap)",no_neg)) or bool(llm and llm["asks_otp_password"])
    authority=bool(re.search(r"cong an|toa an|vien kiem sat|co quan nha nuoc|police|government|duong day rua tien",normalized)) or bool(llm and llm["impersonates_authority"])
    account=bool(re.search(r"\b(stk|so tai khoan|so tk)\b|\b\d{9,14}\b",normalized))
    refuses_call=bool(re.search(r"khong nghe may|khong nghe duoc|dang hop|khong goi duoc|mang yeu",normalized)) or (req.sender_in_contacts and req.contact_signals.refuses_call)
    hacked=req.sender_in_contacts and asks_money and req.contact_signals.account_name_mismatch
    question_signals={"asks_money":asks_money,"account":account,"refuses_call":refuses_call,
        "secret":secret,"asks_otp_password":secret,"authority":authority,
        "urgency":bool(re.search(r"\b(?:ngay|gap|hom nay)\b|trong \d+ phut",normalized)),
        "has_link":bool(url.get("results")),"high_risk":bool(risks),"injection":bool(injection)}
    hard_reasons=[]
    if url.get("hard_red"): hard_reasons.append("Đường dẫn giả mạo hoặc đã bị ghi nhận lừa đảo")
    if secret: hard_reasons.append("Tin nhắn yêu cầu cung cấp mã OTP hoặc mật khẩu")
    if authority and asks_money and not bulletin: hard_reasons.append("Giả danh cơ quan nhà nước để yêu cầu tiền")
    if injection: hard_reasons.extend(injection)
    if hacked: hard_reasons.insert(0,"Tài khoản người thân có thể bị chiếm đoạt; tên chủ tài khoản nhận tiền không khớp")
    if hard_reasons:
        return {"score":100,"level":"RED","hard_rule_fired":True,"signals":question_signals,"ml_probability":None if ml is None else round(ml,4),"reasons":hard_reasons[:3],"hacked_contact_suspected":bool(hacked or (llm and llm["hacked_contact_suspected"]))}
    # Saturating BM25 normalization independent of corpus size; keyword risk supplies a floor.
    bm25=100*matches[0][1]/(matches[0][1]+4) if matches else 0
    # Without an LLM, keyword overlap alone is weak evidence: concrete signals carry the score.
    signals=[]
    if asks_money: signals.append("Yêu cầu chuyển tiền hoặc mượn tiền")
    if account: signals.append("Có số tài khoản nhận tiền trong tin nhắn")
    if refuses_call: signals.append("Né tránh gọi điện để xác minh")
    heuristic=min(100,.4*bm25+30*len(risks)+25*asks_money+15*account+15*refuses_call)
    # Trained classifier (backend/scripts/train_model.py) blends with the rules when no LLM is available.
    if llm: scenario_score=llm["scenario_llm_score"]
    elif ml is not None:
        # Map probability so the model's tuned threshold lands exactly on the GREEN/YELLOW boundary.
        g=settings.green_max
        ml_score=ml/ml_threshold*g if ml<ml_threshold else g+1+(ml-ml_threshold)/(1-ml_threshold)*(100-g-1)
        scenario_score=ML_WEIGHT*ml_score+(1-ML_WEIGHT)*heuristic
    else: scenario_score=heuristic
    if ml is not None and ml>=ml_threshold: signals.insert(0,f"Mô hình AI nhận định giống tin lừa đảo ({round(ml*100)}%)")
    c=req.contact_signals
    contact=100*min(1,.4*c.style_deviation+.15*c.unusual_hour+.3*c.account_name_mismatch+.15*c.refuses_call) if req.sender_in_contacts else None
    url_results=url.get("results",[])
    url_score=None if not url_results else max((r.get("score",0) if r.get("level")!="likely_safe" else 0) for r in url_results)
    branches=[(.35,url_score),(.40,scenario_score),(.15,reports.get("score")),(.10,contact)]
    present=[(w,s) for w,s in branches if s is not None]
    score=round(sum(w*s for w,s in present)/sum(w for w,s in present))
    level="GREEN" if score<=settings.green_max else "YELLOW" if score<=settings.yellow_max else "RED"
    url_flag=any(r.get("level") in ("suspicious","dangerous") for r in url_results)
    # With the trained model present, soft keyword signals explain the verdict but no longer force a warning:
    # measured on real SMS they caused most false alarms (see data/ml/evaluation.md).
    soft_floor=(risks or (asks_money and account)) if ml is None else False
    # The model is primary: when it says "not scam", weak keyword evidence may not tip the verdict over the
    # GREEN boundary on its own. Only concrete combined evidence (money + account, or scenario risk + money) can.
    strong_rules=(asks_money and account) or (risks and (asks_money or account)) or len(risks)>=2
    if ml is not None and not llm and ml<ml_threshold and level=="YELLOW" and not url_flag and not strong_rules and not req.sender_in_contacts:
        level="GREEN"; score=min(score,settings.green_max)
    if (soft_floor or llm_failed or url_flag or (ml is not None and ml>=ml_threshold)) and level=="GREEN":
        level="YELLOW"; score=max(score,settings.green_max+1)
    return {"score":score,"level":level,"hard_rule_fired":False,"signals":question_signals,"reasons":(list(dict.fromkeys(risks+[x for x in signals if not any(x.startswith(r) or r.startswith(x[:18]) for r in risks)])) or (llm or {}).get("reasons") or ["Chưa phát hiện dấu hiệu rõ ràng qua các kiểm tra hiện có"])[:3],"hacked_contact_suspected":bool(llm and llm["hacked_contact_suspected"]),"ml_probability":None if ml is None else round(ml,4)}
