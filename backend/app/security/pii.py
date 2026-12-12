import re

def mask_pii(text: str) -> str:
    # Account-labelled sequences remain available to local indicator checks.
    accounts = {}
    def preserve(m):
        key = f"[ACCOUNT_{chr(65 + len(accounts))}]"
        accounts[key] = m[0]
        return key
    text = re.sub(r"(?:stk|(?:so )?tai khoan(?: ngan hang)?|(?:số )?tài khoản(?: ngân hàng)?|bank account)\s*[:：]?\s*\d(?:[ -]?\d){5,18}", preserve, text, flags=re.I)
    text = re.sub(r"((?:mã\s*otp|ma\s*otp|[o0][.\s]*t[.\s]*p|mã xác thực|ma xac thuc|mã xác nhận|ma xac nhan|verification code|security code|code|pin)[^\d\n.!?]{0,25}?)\d{4,8}\b", r"\1[OTP]", text, flags=re.I)
    text = re.sub(r"\b\d{6}\b(?=\s*(?:là|la)?\s*(?:mã\s*)?otp)", "[OTP]", text, flags=re.I)
    text = re.sub(r"((?:mk\s*:|mật khẩu|mat khau|password)\s*[:：=]?\s*)[^\s,;]+", r"\1[PASSWORD]", text, flags=re.I)
    text = re.sub(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", "[SO_THE]", text)
    text = re.sub(r"(?<!\d)(?:\d[ -]?){11}\d(?!\d)", "[CCCD]", text)
    for key, value in accounts.items():
        text = text.replace(key, value)
    return text
