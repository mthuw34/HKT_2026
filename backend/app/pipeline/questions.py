"""Stateless verification questions; never collect additional personal data."""
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from app.config import settings
from app.models import Question
from app.text_utils import normalize_text
from app.pipeline.url_check import extract_urls


@lru_cache(maxsize=1)
def _brands():
    path = Path(__file__).resolve().parents[2] / "third_party/phishfinder/data/brands.json"
    return json.loads(path.read_text(encoding="utf-8"))


def domain_from_url(url):
    return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower().rstrip(".")


_DISPLAY={"vietcombank":"Vietcombank","techcombank":"Techcombank","vietinbank":"VietinBank","bidv":"BIDV","agribank":"Agribank","mbbank":"MB Bank","tpbank":"TPBank","vpbank":"VPBank","acb":"ACB","sacombank":"Sacombank","momo":"MoMo","zalopay":"ZaloPay","shopee":"Shopee","lazada":"Lazada","tiki":"Tiki","viettel":"Viettel","vnpt":"VNPT","evn":"EVN"}
def _display(name: str) -> str:
    return _DISPLAY.get(name.lower(), name[:1].upper() + name[1:])

def extract_entities(text_original, normalized) -> dict:
    """Request metadata and checked domains are attached by the orchestrator."""
    money = re.search(r"\[MONEY\]|\d[\d.,]*\s*(?:triệu|trieu|nghìn|nghin|ngàn|ngan|tỷ|ty|tr|k|đồng|dong|vnđ|vnd)\b", text_original, re.I)
    account = re.search(r"(?:stk|số tài khoản|so tai khoan|số tk|so tk)\s*[:：]?\s*(\d(?:[ -]?\d){5,18})", text_original, re.I)
    holder = None
    if account:
        nearby = text_original[max(0, account.start()-90):account.end()+100]
        upper = re.search(r"\b[A-ZÀ-ỸĐ]{2,}(?:[ \t]+[A-ZÀ-ỸĐ]{1,}){1,4}\b", text_original[account.end():account.end()+100])
        if not upper:
            upper = re.search(r"\b[A-ZÀ-ỸĐ]{2,}(?:[ \t]+[A-ZÀ-ỸĐ]{1,}){1,4}\b", text_original[max(0, account.start()-80):account.start()])
        named = re.search(r"(?:tên|ten|chủ tk|chu tk|người nhận|nguoi nhan)\s*[:：]?\s*([^\d\n,;.]{3,60})", nearby, re.I)
        holder = upper[0] if upper else (named[1].strip() if named else None)
    brands = []
    for name, info in _brands().items():
        if any(re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", normalized) for alias in [name, *info.get("aliases", [])]):
            brands.append({"name": _display(name), "official": info["official"]})
    authorities = {"cong an": "công an", "toa an": "tòa án", "vien kiem sat": "viện kiểm sát", "dien luc": "điện lực", "nha mang": "nhà mạng", "thue": "thuế", "bhxh": "BHXH", "bao hiem xa hoi": "BHXH"}
    authority = next((v for k, v in authorities.items() if re.search(r"\b"+k+r"\b", normalized)), None)
    order = re.search(r"(?:mã đơn(?: hàng)?|ma don(?: hang)?|đơn hàng|don hang)\s*[:#]?\s*([A-Z0-9][A-Z0-9-]{3,30})\b", text_original, re.I)
    company = re.search(r"(?:công ty|cong ty|ứng dụng|ung dung|app)\s+([^,.;:\n]{2,40})", text_original, re.I)
    return {"sender": None, "money": money[0] if money else None,
            "account_number": re.sub(r"\D", "", account[1]) if account else None,
            "account_holder": holder, "domains": list(dict.fromkeys(domain_from_url(u) for u in extract_urls(text_original))),
            "brands": brands, "authority": authority, "order_code": order[1] if order else None,
            "company": company[1].strip() if company else None,
            "app_name": company[1].strip() if company else None}


def _question(id, text, options, why="Câu trả lời giúp bạn kiểm tra tin nhắn trước khi làm theo."):
    return Question(id=id, text=text, why=why, options=[
        {"id": oid, "label": label, "risk_delta": delta, "sets": flags}
        for oid, label, delta, flags in options])


def generate_questions(req, normalized, entities, signals: dict, level, scenario_id, answered_ids) -> list[Question]:
    questions = []
    sender = entities.get("sender") or req.sender
    def add(id, text, yes_safe=True):
        questions.append(_question(id, text, [
            ("yes", "Có", -20 if yes_safe else 25, []),
            ("no", "Không", 25 if yes_safe else -15, []),
            ("unknown", "Chưa rõ", 5, [])]))
    if level == "RED":
        questions.append(_question("already_acted", "Bạn đã lỡ chuyển tiền, gửi mã hoặc bấm vào link chưa?", [
            ("yes", "Đã làm", 60, ["money_sent"]), ("no", "Chưa làm", 0, [])]))
    named_sender = bool(re.search(r"[^\W\d_]", sender, re.UNICODE)) and req.sender_type != "phone"
    if signals.get("asks_money") and (req.sender_in_contacts or named_sender):
        questions.append(_question("call_verify", f"Bạn đã gọi cho {sender} bằng số điện thoại quen thuộc để hỏi lại chưa?", [
            ("confirmed", f"Đã gọi, đúng là {sender} nhờ", -35, ["verified_legit"]),
            ("denied", f"Đã gọi, {sender} nói không hề nhắn", 60, ["hacked_contact"]),
            ("unknown", "Chưa gọi / không gọi được", 10, [])]))
    if entities.get("account_number") and entities.get("account_holder"):
        add("holder_match", f"Tài khoản nhận tiền đứng tên {entities['account_holder']}. Đây có đúng là tên của {sender} không?")
    for domain in entities.get("domains", []):
        brands = entities.get("brands", [])
        brand = next((b for b in brands if b["name"].lower().replace(" ","") in domain), brands[0] if brands else None)
        if brand and not any(domain == d or domain.endswith("."+d) for d in brand["official"]):
            add("brand_expected:"+domain, f"Bạn có đang chờ tin từ {brand['name']} không? Link dẫn tới {domain}, trang chính thức là {brand['official'][0]}.")
        elif not brand:
            add("link_expected:"+domain, f"Bạn có đang chờ tin có đường dẫn tới {domain} này không?")
    if signals.get("authority") or entities.get("authority"):
        add("authority_secret", "Họ có dặn bạn giữ bí mật, không được kể với người nhà không?", False)
        add("authority_contact", f"Cơ quan {entities.get('authority') or 'được nhắc tới'} có từng làm việc với bạn qua Zalo/tin nhắn chưa?")
    if signals.get("asks_otp_password") or signals.get("secret"):
        add("otp_initiated", "Bạn có vừa tự đăng nhập hay đăng ký dịch vụ nào không?")
    if re.search(r"trung thuong|nhan qua|qua tang|nhan thuong|dong phi|phi nhan", normalized):
        brand = next(iter(entities.get("brands", [])), {}).get("name", "bên gửi tin")
        add("prize_participated", f"Bạn có tham gia chương trình nào của {brand} không?")
    if re.search(r"viec lam|nhan viec|nhiem vu|hoa hong|tuyen dung", normalized):
        add("job_deposit", "Họ có yêu cầu bạn nạp tiền trước để nhận việc/hoa hồng không?", False)
    if re.search(r"chuyen nham|chuyen tien nham", normalized):
        add("transfer_received", f"Bạn đã mở app ngân hàng (không bấm link) để kiểm tra thực sự có khoản {entities.get('money') or 'tiền đó'} về chưa?")
    if re.search(r"shipper|don hang|giao hang", normalized):
        add("order_expected", f"Bạn có đặt đơn hàng {entities.get('order_code') or 'được nhắc tới'} này không?")
    if re.search(r"bat coc|gap nan|cap cuu|tai nan|tong tien", normalized):
        add("relative_reached", "Bạn đã gọi được cho người thân đó bằng số quen chưa?")
    if not req.sender_in_contacts and (signals.get("asks_money") or signals.get("has_link")):
        add("sender_known", f"Bạn có biết người/số {sender} này không?")
    # Urgency already written in the text is known; ask only when money is requested without it (often pushed by phone).
    if signals.get("asks_money") and not signals.get("urgency"):
        add("urgency", "Người gửi có gọi điện hoặc nhắn thêm để giục bạn chuyển ngay không?", False)
    if not questions and level == "YELLOW":
        add("independent_verify", "Bạn đã kiểm tra tin này qua số điện thoại quen thuộc hoặc kênh chính thức chưa?")
    return [q for q in questions if q.id not in answered_ids][:3]


def sanitize_llm_questions(raw) -> list[Question]:
    if not isinstance(raw, list):
        return []
    def safe(value):
        if not isinstance(value, str) or not value.strip() or len(value) > 160:
            return False
        text = normalize_text(value)
        if extract_urls(value) or re.search(r"\d(?:[\s().+-]*\d){5,}", value):
            return False
        return not (re.search(r"(?:nhap|gui|cung cap|doc|chia se|dien|send|enter|provide|share).{0,60}(?:otp|ma\b|mat khau|password|so the|card|cccd|can cuoc)", text)
                    or re.search(r"(?:otp|mat khau|password|so the|cccd).{0,40}(?:gui|nhap|cung cap|send|enter)", text)
                    or re.search(r"(?:hay|vui long|moi ban)\s+(?:nhap|dien|gui)|o nhap|tra loi tu do|free.?text", text))
    result = []
    for item in raw:
        try:
            question = Question.model_validate(item)
        except (ValueError, TypeError):
            continue
        if not re.fullmatch(r"[a-zA-Z0-9_:-]{1,80}", question.id):
            continue
        if not all(safe(s) for s in [question.text, question.why, *[o.label for o in question.options]]):
            continue
        if len({o.id for o in question.options}) != len(question.options):
            continue
        if not all(re.fullmatch(r"[a-zA-Z0-9_:-]{1,80}", o.id) for o in question.options):
            continue
        for option in question.options:
            option.risk_delta = max(-40, min(60, option.risk_delta))
            option.sets = [s for s in option.sets if s in {"hacked_contact", "money_sent", "verified_legit"}]
        result.append(question)
    return result[:2]


def apply_answers(risk: dict, answers, hard_rule_fired: bool) -> dict:
    result = dict(risk)
    unique = {}
    for answer in answers:
        item = answer.model_dump() if hasattr(answer, "model_dump") else answer
        unique.setdefault(item["question_id"], item)
    if not unique:
        return result
    deltas = [max(-40, min(60, a["risk_delta"])) for a in unique.values()]
    delta = sum(d for d in deltas if d > 0) + max(-50, sum(d for d in deltas if d < 0))
    score = max(0, min(100, result["score"] + delta))
    if hard_rule_fired:
        score = max(settings.green_max + 1, score)
    flags = {s for a in unique.values() for s in a.get("sets", []) if s in {"hacked_contact", "money_sent", "verified_legit"}}
    if "hacked_contact" in flags or "money_sent" in flags:
        score = max(settings.yellow_max + 1, score)
    result.update(score=score, level="GREEN" if score <= settings.green_max else "YELLOW" if score <= settings.yellow_max else "RED")
    if "hacked_contact" in flags:
        result["hacked_contact_suspected"] = True
    if "money_sent" in flags:
        emergency = "Gọi ngay tổng đài ngân hàng yêu cầu phong tỏa giao dịch, báo công an 113 và bấm Lưu bằng chứng."
        result["advice"] = [emergency, *result.get("advice", [])][:3]
    strongest = max(deltas, key=abs)
    summary = ("Bạn xác nhận người quen phủ nhận tin nhắn; có dấu hiệu tài khoản bị chiếm đoạt." if "hacked_contact" in flags else
               "Bạn đã làm theo tin nhắn; cần xử lý khẩn cấp." if "money_sent" in flags else
               "Câu trả lời xác minh cho thấy cần thận trọng hơn." if strongest > 0 else
               "Câu trả lời xác minh giúp giảm nghi ngờ." if strongest < 0 else
               "Đã ghi nhận câu trả lời xác minh của bạn.")
    previous = result.get("reasons", [])
    if result["level"] == "GREEN" or strongest < 0:
        previous = [r for r in previous if not r.startswith("Mô hình AI")]
    result["reasons"] = [summary, *previous][:3]
    return result
