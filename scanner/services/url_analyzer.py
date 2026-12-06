"""Static Phishing URL Scanner with Scikit-learn ML + Rule-Based Fallback.

SECURITY: This module NEVER visits, fetches, resolves DNS for, or executes
any submitted URL. All inspection is strictly static lexical analysis.
"""

import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import joblib
import numpy as np
from django.conf import settings

from ml.features import (
    BRAND_KEYWORDS,
    SUSPICIOUS_KEYWORDS,
    extract_url_features,
    is_ip_hostname,
    split_domain_parts,
)

MODEL_PATH = Path(settings.BASE_DIR) / 'ml' / 'models' / 'url_phishing_model.joblib'
METRICS_PATH = Path(settings.BASE_DIR) / 'ml' / 'models' / 'model_metrics.json'

_DOMAIN_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = {
    'password', 'passwd', 'pwd', 'otp', 'passcode', 'pin', 'cvv', 'ssn',
    'secret', 'auth_token', 'session_key',
}
_REDIRECT_QUERY_KEYS = {'redirect', 'redirect_uri', 'redirect_url', 'next', 'url', 'dest', 'return', 'return_to', 'to'}


class URLValidationError(ValueError):
    """Raised when the user submits an invalid or unsupported URL string."""


@lru_cache(maxsize=1)
def load_ml_bundle():
    """Load the trained Scikit-learn model bundle if available."""
    if not MODEL_PATH.exists():
        return None
    try:
        return joblib.load(MODEL_PATH)
    except Exception:
        return None


def get_model_metrics() -> dict | None:
    """Load real evaluated ML model metrics if available."""
    if not METRICS_PATH.exists():
        return None
    try:
        return json.loads(METRICS_PATH.read_text(encoding='utf-8'))
    except Exception:
        return None


def validate_and_normalize_url(raw_url: str) -> tuple[str, bool]:
    """Validate URL syntax statically and return (normalized_url, scheme_was_supplied)."""
    if not raw_url or not isinstance(raw_url, str):
        raise URLValidationError('Please enter a URL to scan.')

    cleaned = raw_url.strip()
    if len(cleaned) > 2048:
        raise URLValidationError('URL exceeds the maximum supported length of 2048 characters.')
    if any(ch.isspace() for ch in cleaned):
        raise URLValidationError('URL cannot contain spaces or whitespace characters.')

    lower = cleaned.lower()
    if lower.startswith(('javascript:', 'data:', 'vbscript:', 'file:')):
        raise URLValidationError(
            'Unsupported or unsafe URI scheme. Enter an HTTP/HTTPS web URL or domain.'
        )

    scheme_supplied = '://' in cleaned
    candidate = cleaned if scheme_supplied else f'http://{cleaned}'

    try:
        parsed = urlparse(candidate)
    except ValueError as exc:
        raise URLValidationError('Malformed URL structure could not be parsed.') from exc

    if parsed.scheme.lower() not in ('http', 'https'):
        raise URLValidationError('Only HTTP and HTTPS URLs are supported for scanning.')

    hostname = (parsed.hostname or '').lower()
    if not hostname:
        raise URLValidationError('URL must include a valid domain name or IP address.')

    if not is_ip_hostname(hostname):
        if '.' not in hostname and hostname != 'localhost':
            raise URLValidationError('Enter a complete domain name (for example, https://example.com).')
        labels = hostname.split('.')
        if any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
            raise URLValidationError('Hostname contains invalid domain characters.')

    try:
        _ = parsed.port
    except ValueError as exc:
        raise URLValidationError('URL contains an invalid port number.') from exc

    return candidate, scheme_supplied


def _classify_score(score: int) -> str:
    if score >= 60:
        return 'High Risk'
    if score >= 30:
        return 'Suspicious'
    return 'Safe'


def analyze_url(raw_url: str) -> dict:
    """Perform full static URL phishing analysis without making any network requests."""
    normalized_url, scheme_supplied = validate_and_normalize_url(raw_url)
    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or '').lower()
    path = parsed.path or ''
    query = parsed.query or ''
    lower_path = path.lower()
    url_len = len(normalized_url)

    features = extract_url_features(normalized_url)
    (
        domain_len,
        is_https,
        has_ip,
        _num_dots_domain,
        num_subdomains,
        num_hyphens_domain,
        num_at,
        domain_digits,
        domain_digit_ratio,
        _domain_letter_ratio,
        domain_entropy,
        _domain_kw_count,
        _path_kw_count,
        _brand_imp_flag,
        has_suspicious_tld,
        has_free_hosting,
        has_url_shortener,
        has_punycode,
        _has_double_slash_redirect,
        has_non_standard_port,
    ) = features

    reg_domain, subdomain_part, tld = split_domain_parts(hostname)
    reg_root_label = reg_domain.split('.')[0] if reg_domain else ''

    indicators = []
    heuristic_score = 0

    # 1. Protocol / HTTPS inspection
    if not scheme_supplied:
        heuristic_score += 18
        indicators.append({
            'label': 'Missing URL Scheme (Defaulted to HTTP)',
            'severity': 'medium',
            'detail': 'No protocol was specified; unencrypted HTTP was assumed for static inspection.',
        })
    elif is_https == 0.0:
        heuristic_score += 24
        indicators.append({
            'label': 'Unencrypted HTTP Protocol',
            'severity': 'medium',
            'detail': 'The URL uses HTTP instead of HTTPS, offering no transport encryption or TLS identity.',
        })

    # 2. Direct IP-address host
    if has_ip == 1.0:
        heuristic_score += 38
        indicators.append({
            'label': 'Direct IP Address Host',
            'severity': 'high',
            'detail': f'Host uses a raw IP address ({hostname}) instead of a registered domain name.',
        })

    # 3. Domain-level anomalies (analyzed separately from path and query)
    if has_punycode == 1.0:
        heuristic_score += 28
        indicators.append({
            'label': 'Punycode / Homograph Domain (xn--)',
            'severity': 'high',
            'detail': 'Domain uses Punycode encoding, which can disguise look-alike characters (IDN homograph attack).',
        })

    if has_suspicious_tld == 1.0:
        leaf_tld = tld.split('.')[-1] if tld else ''
        heuristic_score += 20
        indicators.append({
            'label': 'High-Risk / Frequently Abused TLD',
            'severity': 'medium',
            'detail': f'Top-level domain ".{leaf_tld}" is frequently associated with disposable phishing domains.',
        })

    if has_free_hosting == 1.0:
        heuristic_score += 18
        indicators.append({
            'label': 'Free App / Static Hosting Domain',
            'severity': 'medium',
            'detail': f'Host ({hostname}) uses a shared/free hosting platform commonly abused for credential pages.',
        })

    if has_url_shortener == 1.0:
        heuristic_score += 18
        indicators.append({
            'label': 'URL Shortener Service',
            'severity': 'medium',
            'detail': 'Shortened URLs obscure the final destination and require caution before clicking.',
        })

    if num_subdomains >= 3:
        heuristic_score += 18
        indicators.append({
            'label': 'Excessive Subdomain Nesting',
            'severity': 'medium',
            'detail': f'Contains {int(num_subdomains)} subdomain levels outside "{reg_domain}", a common spoofing tactic.',
        })

    if num_hyphens_domain >= 2:
        heuristic_score += 14
        indicators.append({
            'label': 'Hyphen-Heavy Domain Name',
            'severity': 'medium',
            'detail': f'Hostname contains {int(num_hyphens_domain)} hyphens, often seen in deceptive look-alike domains.',
        })

    if domain_entropy >= 3.85 and len(reg_domain) >= 10:
        heuristic_score += 14
        indicators.append({
            'label': 'High Domain Character Randomness',
            'severity': 'medium',
            'detail': f'Domain entropy is {domain_entropy:.2f}, suggesting an auto-generated or randomized hostname.',
        })

    if domain_digit_ratio >= 0.35 and domain_digits >= 4 and has_ip == 0.0:
        heuristic_score += 14
        indicators.append({
            'label': 'Digit-Heavy Domain Name',
            'severity': 'medium',
            'detail': f'Hostname contains {int(domain_digits)} digits ({domain_digit_ratio * 100:.0f}% of hostname).',
        })

    # 4. Brand impersonation in authority or path ONLY (never search query values)
    authority_and_path = f'{hostname}{lower_path}'
    matched_brands = [
        b for b in BRAND_KEYWORDS
        if b in authority_and_path and b != reg_root_label
    ]
    if matched_brands:
        heuristic_score += 30
        indicators.append({
            'label': 'Potential Brand Impersonation Pattern',
            'severity': 'high',
            'detail': (
                f'References brand name(s) ({", ".join(matched_brands[:3])}) in hostname/path '
                f'outside the registered domain ({reg_domain}).'
            ),
        })

    # 5. Suspicious keywords separated by domain vs path (never search query text)
    domain_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in hostname and kw != reg_root_label})
    path_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_path})
    if domain_keywords:
        pts = 24 if len(domain_keywords) >= 2 else 16
        heuristic_score += pts
        indicators.append({
            'label': 'Suspicious Keyword(s) in Domain Name',
            'severity': 'high' if len(domain_keywords) >= 2 else 'medium',
            'detail': f'Domain contains sensitive keyword(s): {", ".join(domain_keywords[:5])}.',
        })

    if len(path_keywords) >= 2:
        heuristic_score += 16
        indicators.append({
            'label': 'Multiple Sensitive Keywords in Path',
            'severity': 'medium',
            'detail': f'Path contains credential/action terms: {", ".join(path_keywords[:5])}.',
        })
    elif path_keywords:
        heuristic_score += 6
        indicators.append({
            'label': 'Sensitive Action Keyword in Path',
            'severity': 'low',
            'detail': f'Path references "{path_keywords[0]}".',
        })

    # 6. Unusual URL structures & targeted query inspection (harmless query params are NOT penalized)
    if num_at > 0:
        heuristic_score += 34
        indicators.append({
            'label': 'Embedded "@" Credential/Redirect Trick',
            'severity': 'high',
            'detail': 'Contains "@" in the URL authority, which can mislead users about the real destination host.',
        })

    if '//' in path:
        heuristic_score += 16
        indicators.append({
            'label': 'Nested Double-Slash Redirect Pattern',
            'severity': 'medium',
            'detail': 'URL path contains "//", which may indicate path manipulation or open-redirect routing.',
        })

    if has_non_standard_port == 1.0:
        heuristic_score += 18
        indicators.append({
            'label': 'Non-Standard Network Port',
            'severity': 'medium',
            'detail': f'Specifies unusual port {parsed.port}, uncommon for legitimate public web services.',
        })

    parsed_qs = parse_qs(query, keep_blank_values=True)
    sensitive_keys_found = sorted(k for k in parsed_qs if k.lower() in _SENSITIVE_QUERY_KEYS)
    if sensitive_keys_found:
        heuristic_score += 14
        indicators.append({
            'label': 'Sensitive Credential Parameter in Query',
            'severity': 'medium',
            'detail': f'Query includes sensitive parameter name(s): {", ".join(sensitive_keys_found[:4])}.',
        })

    redirect_targets = []
    for k, vals in parsed_qs.items():
        if k.lower() in _REDIRECT_QUERY_KEYS and any(
            v.lower().startswith(('http://', 'https://', '//')) for v in vals
        ):
            redirect_targets.append(k)
    if redirect_targets:
        heuristic_score += 18
        indicators.append({
            'label': 'External Redirect Parameter in Query',
            'severity': 'medium',
            'detail': f'Query parameter(s) ({", ".join(redirect_targets[:3])}) pass an external URL redirect target.',
        })

    # 7. Suspicious URL encoding in path/authority (ignore normal %20/%2B search query encoding)
    path_pct_count = path.count('%')
    has_dangerous_encoding = any(
        seq in lower_path or seq in hostname
        for seq in ('%00', '%40', '%25')
    )
    if has_dangerous_encoding or path_pct_count >= 5:
        heuristic_score += 14
        indicators.append({
            'label': 'Suspicious URL Encoding in Path',
            'severity': 'medium' if has_dangerous_encoding else 'low',
            'detail': 'Path contains unusual or obfuscated percent-encoding sequences.',
        })

    # 8. Supporting path/URL length signal ONLY when other suspicious cues already exist
    if heuristic_score > 0 and (len(path) >= 100 or url_len >= 180):
        heuristic_score += 6
        indicators.append({
            'label': 'Long Obfuscated Path/URL Structure',
            'severity': 'low',
            'detail': f'Combined with other flags, total URL length is {url_len} characters.',
        })

    heuristic_score = min(100, heuristic_score)

    # 9. Scikit-learn ML Model Prediction (with transparent rule-based fallback)
    bundle = load_ml_bundle()
    ml_probability = None

    if bundle is not None:
        model = bundle['model']
        model_name = bundle.get('model_name', 'Scikit-learn Classifier')
        X_vec = np.array([features], dtype=np.float32)
        proba = model.predict_proba(X_vec)[0]
        # Target 1 = phishing, Target 0 = legitimate
        ml_probability = float(proba[1])
        ml_score = int(round(ml_probability * 100))

        if heuristic_score == 0 and is_https == 1.0:
            # Clean HTTPS URL with zero domain/path/query risk indicators:
            # keep weak ML noise bounded in the Safe range (< 25).
            combined_score = min(24, int(round(ml_score * 0.25)))
        else:
            combined_score = int(round((heuristic_score * 0.70) + (ml_score * 0.30)))
            if heuristic_score >= 60:
                combined_score = max(combined_score, heuristic_score)
            elif is_https == 0.0 and heuristic_score >= 22:
                combined_score = max(combined_score, 30)

        risk_score = max(0, min(100, combined_score))
        detection_method = f'Hybrid ML ({model_name}) + Static Heuristics'
    else:
        risk_score = heuristic_score
        detection_method = 'Rule-Based Static Analysis (ML Fallback)'

    classification = _classify_score(risk_score)

    if not indicators:
        indicators.append({
            'label': 'No High-Risk Static Anomalies Found',
            'severity': 'safe',
            'detail': (
                f'URL uses HTTPS with a clean registered domain ({reg_domain}) and no suspicious '
                'domain, path, or redirect patterns.'
            ),
        })

    if classification == 'High Risk':
        explanation = (
            f'This URL scored {risk_score}/100 (High Risk) under {detection_method}. '
            'Multiple strong phishing characteristics were identified statically without visiting the link.'
        )
    elif classification == 'Suspicious':
        explanation = (
            f'This URL scored {risk_score}/100 (Suspicious) under {detection_method}. '
            'At least one encryption, domain-pattern, or structural warning was detected.'
        )
    else:
        explanation = (
            f'This URL scored {risk_score}/100 (Safe) under {detection_method}. '
            'Static inspection of the registered domain, path, and query found no phishing indicators.'
        )

    if ml_probability is not None:
        explanation += f' The Scikit-learn model estimated a {ml_probability * 100:.1f}% phishing pattern probability.'

    recommendations = []
    if classification in ('High Risk', 'Suspicious'):
        recommendations.extend([
            'Do not enter passwords, OTP codes, or payment details on this site.',
            'Verify the registered domain independently by typing the official website address manually.',
        ])
        if is_https == 0.0:
            recommendations.append('Avoid transmitting any sensitive data over unencrypted HTTP.')
        if has_ip == 1.0 or has_punycode == 1.0 or matched_brands:
            recommendations.append('Report this suspicious link to your IT or security team if received via email or SMS.')
    else:
        recommendations.extend([
            'Static checks look clean, but always verify the sender context before trusting any link.',
            'Confirm the browser padlock and exact registered domain before signing in.',
        ])

    return {
        'url': normalized_url,
        'normalized_domain': hostname[:255],
        'registered_domain': reg_domain[:255],
        'classification': classification,
        'risk_score': risk_score,
        'heuristic_score': heuristic_score,
        'detection_method': detection_method,
        'ml_probability': round(ml_probability, 4) if ml_probability is not None else None,
        'indicators': indicators,
        'explanation': explanation,
        'recommendations': recommendations,
        'stats': {
            'url_length': int(url_len),
            'domain_length': int(domain_len),
            'path_length': len(path),
            'query_length': len(query),
            'https': bool(is_https),
            'ip_address': bool(has_ip),
            'subdomains': int(num_subdomains),
            'digits': int(domain_digits),
            'domain_entropy': round(domain_entropy, 2),
        },
    }
