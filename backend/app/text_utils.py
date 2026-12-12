import re
import unicodedata

def normalize_text(text: str) -> str:
    text = text.lower().replace("đ", "d")
    text = "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")
    text = re.sub(r"(?<![a-z0-9])0tp(?![a-z0-9])", "otp", text)
    text = re.sub(r"(?<![a-z])(?:[a-z][.])+[a-z](?![a-z])", lambda m: m[0].replace(".", ""), text)
    text = re.sub(r"(?<![a-z])(?:[a-z]\s+){2,}[a-z](?![a-z])", lambda m: re.sub(r"\s", "", m[0]), text)
    return re.sub(r"\s+", " ", text).strip()
