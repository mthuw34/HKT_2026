import ipaddress
import re
from typing import Optional

from .parser import ParsedURL

# (points, reason) or (points, reason, params); params holds the details the extension shows in
# plain words, such as {"brand": "vietcombank"}, {"days": 3} or {"suffix": "xyz"}
Finding = Optional[tuple]

SUSPICIOUS_TLDS = {"xyz", "top", "click", "icu", "buzz", "cfd", "sbs", "shop", "online", "site", "live", "vip"}

SUSPICIOUS_KEYWORDS = [
    "xacthuc", "xac-thuc", "dangnhap", "dang-nhap", "login", "verify",
    "khoa-tai-khoan", "mo-khoa", "nhanqua", "nhan-qua", "trungthuong",
    "hoantien", "hoan-tien", "update", "secure", "otp",
    "nganhang", "ngan-hang", "ebanking", "tinchap", "quatang", "qua-tang", "nhantien", "chuyentien",
]

# ".com.vn" or ".vn-" before the real suffix: scb.com.vn-ax.xyz, techcombank.vn-iy.life
FAKE_VN_SUFFIX = re.compile(r"(?:^|[.-])(?:com|gov|net|org|edu)[.-]vn(?:$|[.-])|\.vn-")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "shorturl.at"}


def check_ip_host(u: ParsedURL) -> Finding:
    try:
        ipaddress.ip_address(u.hostname)
        return 30, "URL uses a raw IP address instead of a domain name"
    except ValueError:
        return None

def check_at_symbol(u: ParsedURL) -> Finding:
    if "@" in u.original.split("://", 1)[-1].split("/", 1)[0]:
        return 30, "URL contains '@' before the host, which can disguise the real domain"
    return None

def check_no_https(u: ParsedURL) -> Finding:
    if u.scheme == "http":
        return 10, "Connection is not encrypted (HTTP instead of HTTPS)"
    return None

def check_long_url(u: ParsedURL) -> Finding:
    if len(u.original) > 100:
        return 10, f"URL is unusually long ({len(u.original)} characters)"
    return None

def check_many_subdomains(u: ParsedURL) -> Finding:
    if u.subdomain.count(".") >= 2:
        return 15, f"Excessive number of subdomains ({u.subdomain})"
    return None

def check_suspicious_tld(u: ParsedURL) -> Finding:
    if u.suffix in SUSPICIOUS_TLDS:
        return 15, f"Top-level domain '.{u.suffix}' is frequently abused for phishing", {"suffix": u.suffix}
    return None

def check_keywords(u: ParsedURL) -> Finding:
    text = (u.hostname + u.path + u.query).lower()
    found = [k for k in SUSPICIOUS_KEYWORDS if k in text]
    if found:
        return min(10*len(found), 25), "Contains suspicious keywords: " + ", ".join(found)
    return None

def check_fake_vn_suffix(u: ParsedURL) -> Finding:
    name = u.hostname[: -len(u.suffix) - 1] if u.suffix else u.hostname
    if FAKE_VN_SUFFIX.search(name):
        return 25, f"Hostname imitates a Vietnamese domain, but the real domain is {u.registered_domain}"
    return None

def check_shortener(u: ParsedURL) -> Finding:
    if u.registered_domain in SHORTENERS or u.hostname in SHORTENERS:
        return 10, "URL shortener hides the final destination"
    return None

def check_punycode(u: ParsedURL) -> Finding:
    if "xn--" in u.hostname:
        return 25, "Hostname contains punycode (xn--), which may impersonate Latin characters"
    return None

def to_finding(rule: str, result: tuple) -> dict:
    """A check's result as the reason dict of the API and the extension; params only when given."""
    finding = {"rule": rule, "points": result[0], "reason": result[1]}
    if len(result) > 2:
        finding["params"] = result[2]
    return finding

ALL_CHECKS = [
    check_ip_host, check_at_symbol, check_no_https, check_long_url,
    check_many_subdomains, check_suspicious_tld, check_keywords,
    check_shortener, check_punycode, check_fake_vn_suffix,
]