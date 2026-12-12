from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import tldextract

# One Public Suffix List file for Python and the extension, so both split domains the same way.
# Updated by hand (python -m scripts.update_psl), never fetched at run time.
PSL_FILE = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"
_extract = tldextract.TLDExtract(suffix_list_urls=(PSL_FILE.as_uri(),), cache_dir=None, fallback_to_snapshot=False,
                                 include_psl_private_domains=True)


@dataclass
class ParsedURL:
    original: str
    scheme: str
    hostname: str
    path: str
    query: str
    registered_domain: str
    domain_name: str
    suffix: str
    subdomain: str


def parse_url(raw: str) -> ParsedURL:
    url = raw.strip()

    if "://" not in url:
        url = "http://" + url

    parts = urlparse(url)
    hostname = (parts.hostname or "").lower().rstrip(".")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    ext = _extract(hostname)
    if ext.domain and ext.suffix:
        registered_domain = f"{ext.domain}.{ext.suffix}"
    else:
        registered_domain = hostname

    return ParsedURL(
        original=raw,
        scheme=parts.scheme,
        hostname=hostname,
        path=parts.path,
        query=parts.query,
        registered_domain=registered_domain,
        domain_name=ext.domain or hostname,
        suffix=ext.suffix,
        subdomain=ext.subdomain,
    )
