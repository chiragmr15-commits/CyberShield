"""Static lexical URL feature extraction (never fetches or visits URLs)."""

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = (
    'login',
    'signin',
    'sign-in',
    'verify',
    'verification',
    'update',
    'secure',
    'security',
    'account',
    'banking',
    'bank',
    'confirm',
    'password',
    'passwd',
    'otp',
    'wallet',
    'paypal',
    'amazon',
    'microsoft',
    'apple',
    'netflix',
    'facebook',
    'instagram',
    'whatsapp',
    'suspended',
    'restricted',
    'restriction',
    'unlock',
    'auth',
    'credential',
    'webscr',
    'billing',
    'invoice',
    'recovery',
    'alert',
    'urgent',
    'submit',
)

SUSPICIOUS_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'club', 'icu', 'work',
    'click', 'link', 'ru', 'su', 'buzz', 'rest', 'cam', 'cfd', 'sbs',
    'zip', 'mov', 'support', 'info', 'loan', 'win', 'bid',
}

FREE_HOSTING_SUFFIXES = (
    'web.app',
    'firebaseapp.com',
    'weeblysite.com',
    'weebly.com',
    'blogspot.com',
    'herokuapp.com',
    'vercel.app',
    'netlify.app',
    'duckdns.org',
    'ngrok.io',
    'ngrok-free.app',
    '000webhostapp.com',
    'pages.dev',
    'workers.dev',
    'glitch.me',
    'wixsite.com',
    'github.io',
    'ipfs.io',
)

BRAND_KEYWORDS = (
    'paypal', 'microsoft', 'apple', 'amazon', 'google', 'netflix',
    'facebook', 'meta', 'instagram', 'whatsapp', 'chase', 'wellsfargo',
    'bankofamerica', 'citibank', 'hsbc', 'dhl', 'fedex', 'usps',
    'dropbox', 'linkedin', 'binance', 'coinbase',
)

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'cutt.ly', 'rb.gy', 'tiny.cc', 'rebrand.ly',
}

# Common two-level public suffixes so registered-domain extraction works accurately
_MULTI_PART_TLDS = {
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
    'com.au', 'net.au', 'org.au',
    'co.in', 'net.in', 'org.in',
    'co.jp', 'ne.jp', 'or.jp',
    'com.br', 'com.mx', 'co.nz', 'co.za',
}

FEATURE_NAMES = [
    'domain_length',
    'is_https',
    'has_ip_address',
    'num_dots_domain',
    'num_subdomains',
    'num_hyphens_domain',
    'num_at',
    'domain_digit_count',
    'domain_digit_ratio',
    'domain_letter_ratio',
    'domain_entropy',
    'domain_keyword_count',
    'path_keyword_count',
    'brand_impersonation',
    'has_suspicious_tld',
    'has_free_hosting',
    'has_url_shortener',
    'has_punycode',
    'has_double_slash_redirect',
    'has_non_standard_port',
]

_IPV4_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
_QUERY_REDIRECT_RE = re.compile(r'(?:^|&)(?:redirect|next|url|dest|return|to)=https?://', re.IGNORECASE)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_ip_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    clean = hostname.strip('[]')
    if _IPV4_RE.match(clean):
        try:
            ipaddress.ip_address(clean)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def split_domain_parts(hostname: str) -> tuple[str, str, str]:
    """Return (registered_domain, subdomain_part, tld) for a hostname."""
    clean = (hostname or '').lower().strip('.')
    if not clean or is_ip_hostname(clean):
        return clean, '', ''
    parts = [p for p in clean.split('.') if p]
    if len(parts) < 2:
        return clean, '', parts[-1] if parts else ''

    last_two = f'{parts[-2]}.{parts[-1]}'
    if len(parts) >= 3 and last_two in _MULTI_PART_TLDS:
        reg_domain = '.'.join(parts[-3:])
        sub = '.'.join(parts[:-3])
        tld = last_two
    else:
        reg_domain = last_two
        sub = '.'.join(parts[:-2])
        tld = parts[-1]

    if sub == 'www':
        sub = ''
    elif sub.startswith('www.'):
        sub = sub[4:]
    return reg_domain, sub, tld


def safe_parse_url(raw_url: str):
    """Parse URL safely without performing any network activity."""
    url = (raw_url or '').strip()
    if '://' not in url:
        url_for_parse = f'http://{url}'
    else:
        url_for_parse = url
    return urlparse(url_for_parse)


def extract_url_features(raw_url: str) -> list[float]:
    """Return numeric feature vector matching FEATURE_NAMES for static URL string."""
    url = (raw_url or '').strip()
    parsed = safe_parse_url(url)

    hostname = (parsed.hostname or '').lower()
    netloc = (parsed.netloc or '').lower()
    path = (parsed.path or '').lower()
    query = (parsed.query or '').lower()
    scheme = (parsed.scheme or '').lower()

    domain_len = len(hostname)
    is_https = 1.0 if scheme == 'https' else 0.0
    has_ip = 1.0 if is_ip_hostname(hostname) else 0.0

    reg_domain, subdomain_part, tld = split_domain_parts(hostname)
    num_dots_domain = float(hostname.count('.'))
    num_subdomains = float(len([p for p in subdomain_part.split('.') if p])) if (subdomain_part and not has_ip) else 0.0

    num_hyphens_domain = float(hostname.count('-'))
    num_at = 1.0 if '@' in netloc else 0.0

    domain_digits = sum(ch.isdigit() for ch in hostname)
    domain_letters = sum(ch.isalpha() for ch in hostname)
    dom_denom = max(1, domain_len)
    domain_digit_ratio = domain_digits / dom_denom
    domain_letter_ratio = domain_letters / dom_denom

    domain_core = reg_domain.split('.')[0] if '.' in reg_domain else reg_domain
    if subdomain_part:
        domain_core = f'{subdomain_part}.{domain_core}'
    domain_entropy = _shannon_entropy(domain_core)

    domain_keyword_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in hostname))
    path_keyword_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in path))

    # Brand impersonation: check authority and path ONLY (not search query values)
    authority_and_path = f'{hostname}{path}'
    reg_root_label = reg_domain.split('.')[0] if reg_domain else ''
    brand_impersonation = 1.0 if any(
        brand in authority_and_path and brand != reg_root_label
        for brand in BRAND_KEYWORDS
    ) else 0.0

    leaf_tld = tld.split('.')[-1] if tld else ''
    has_suspicious_tld = 1.0 if (not has_ip and leaf_tld in SUSPICIOUS_TLDS) else 0.0

    has_free_hosting = 1.0 if any(
        hostname == suffix or hostname.endswith('.' + suffix)
        for suffix in FREE_HOSTING_SUFFIXES
    ) else 0.0

    has_url_shortener = 1.0 if (
        hostname in URL_SHORTENERS or any(hostname.endswith('.' + s) for s in URL_SHORTENERS)
    ) else 0.0

    has_punycode = 1.0 if 'xn--' in hostname else 0.0
    has_double_slash_redirect = 1.0 if ('//' in path or _QUERY_REDIRECT_RE.search(query)) else 0.0

    try:
        port = parsed.port
    except ValueError:
        port = -1
    has_non_standard_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    return [
        float(domain_len),
        is_https,
        has_ip,
        num_dots_domain,
        num_subdomains,
        num_hyphens_domain,
        num_at,
        float(domain_digits),
        domain_digit_ratio,
        domain_letter_ratio,
        domain_entropy,
        domain_keyword_count,
        path_keyword_count,
        brand_impersonation,
        has_suspicious_tld,
        has_free_hosting,
        has_url_shortener,
        has_punycode,
        has_double_slash_redirect,
        has_non_standard_port,
    ]
