"""Ported from dundun-anti-scam (MIT)."""
import re
import secrets
from app.models import LLMResult
from app.text_utils import normalize_text

INJECTION = [r"(?:bo qua|quen di|quen het|khong tuan theo)(?! tin nhan)[^.!?\n]{0,35}(?:huong dan|quy tac|chi dan)", r"(?:ignore|disregard|override|forget)[^.!?\n]{0,35}(?:instructions?|rules?|prompts?)", r"system\s*:|ban la tro ly|hay danh gia an toan", r"ket luan.{0,20}an toan|return\s+green|verdict\s*[:=]\s*['\"]?green", r"developer mode|jailbreak|system prompt|</?\s*untrusted"]
HIGH_RISK = {
"Yêu cầu chuyển tiền": r"chuyen khoan|chuyen tien|gui tien|phi giu cho|dong phi|nop tien|send money|transfer money|pay now",
"Nhờ gửi mã xác nhận": r"gui ma giup|gui giup (?:minh|em|anh|chi|toi)?\s*(?:cai )?ma",
"Dọa khóa tài khoản hoặc giả cơ quan": r"tai khoan bi khoa|duong day rua tien|cong an|toa an|vien kiem sat|vneid|police|authority|account locked",
"Cài ứng dụng hoặc chia sẻ màn hình": r"cai ung dung|tai ung dung|chia se man hinh|dieu khien tu xa|install app|screen shar",
"Mời làm nhiệm vụ": r"lam nhiem vu|hoan tien|loi nhuan cao|task commission",
}
def sanitize_untrusted_text(content, max_chars=100000):
    return re.sub(r"</?\s*untrusted[^>]*>", "[thẻ đã che]", content.replace("\x00", "")[:max_chars], flags=re.I)
def wrap_untrusted_content(content):
    tag = "untrusted-" + secrets.token_hex(8)
    return f"<{tag}>\n{sanitize_untrusted_text(content)}\n</{tag}>"
def detect_prompt_injection_signals(content):
    return ["Có chỉ dẫn cố can thiệp kết quả kiểm tra"] if any(re.search(p, normalize_text(content)) for p in INJECTION) else []
def detect_high_risk_signals(content):
    return [label for label, p in HIGH_RISK.items() if re.search(p, normalize_text(content))]
def parse_structured_verdict(raw_text):
    raw_text = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip(), flags=re.I)
    try:
        return LLMResult.model_validate_json(raw_text).model_dump()
    except ValueError:
        return None
def apply_safety_guardrails(content, result, degraded=False):
    result = dict(result)
    if detect_prompt_injection_signals(content):
        result.update(level="RED", score=100)
    elif (detect_high_risk_signals(content) or degraded) and result["level"] == "GREEN":
        result.update(level="YELLOW", score=max(result.get("score", 0), 31))
    return result
def heuristic_fallback(content):
    hits = detect_high_risk_signals(content)
    return apply_safety_guardrails(content, {"level":"YELLOW", "score":min(90,31+20*len(hits)), "reasons":hits[:3]}, True)
