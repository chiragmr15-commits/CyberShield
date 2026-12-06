"""Static Email & Message Phishing Analyzer.

Extracts URLs from email text for static inspection only (never visits or fetches links).
"""

import re

from .url_analyzer import URLValidationError, analyze_url

_URL_EXTRACT_RE = re.compile(
    r'(?:https?://[^\s<>"\'`\])]+)|(?:www\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s<>"\'`\])]*)',
    re.IGNORECASE,
)

URGENCY_PATTERNS = [
    r'\burgent\b',
    r'\bimmediate(?:ly)?\b',
    r'\baction required\b',
    r'\bwithin \d+ hours?\b',
    r'\b24 hours\b',
    r'\bsuspended\b',
    r'\bsuspension\b',
    r'\baccount (?:will be |has been )?(?:locked|closed|terminated|restricted|disabled)\b',
    r'\bfinal warning\b',
    r'\bunauthorized (?:access|login|transaction|activity)\b',
    r'\bsecurity alert\b',
    r'\bfailure to (?:verify|respond|update)\b',
    r'\blegal action\b',
]

CREDENTIAL_OTP_PATTERNS = [
    r'\bpassword\b',
    r'\bpasscode\b',
    r'\bpin\b',
    r'\botp\b',
    r'\bone[- ]time (?:password|passcode|code)\b',
    r'\bverification code\b',
    r'\b2fa\b',
    r'\bmfa\b',
    r'\bconfirm your identity\b',
    r'\bverify your account\b',
    r'\bsign in to verify\b',
    r'\bssn\b',
    r'\bsocial security\b',
    r'\bcredit card\b',
    r'\bcvv\b',
]

BANKING_IMPERSONATION_PATTERNS = [
    r'\bbank(?:ing)?\b',
    r'\bwire transfer\b',
    r'\bpayment (?:failed|declined|pending|held)\b',
    r'\binvoice\b',
    r'\btax refund\b',
    r'\birs\b',
    r'\bpaypal\b',
    r'\bmicrosoft\b',
    r'\bapple id\b',
    r'\bamazon\b',
    r'\bnetflix\b',
    r'\bdhl\b',
    r'\bfedex\b',
    r'\bhr department\b',
    r'\bit support\b',
    r'\bhelpdesk\b',
]

ATTACHMENT_PATTERNS = [
    r'\b[\w-]+\.(?:exe|scr|bat|cmd|vbs|js|jar|ps1|iso|img|hta)\b',
    r'\b[\w-]+\.(?:zip|rar|7z|docm|xlsm|pptm)\b',
    r'\battached (?:invoice|receipt|document|form|file)\b',
    r'\bopen the attachment\b',
    r'\bdownload (?:the )?(?:attachment|invoice|file)\b',
    r'\benable macros\b',
]

UNUSUAL_MESSAGE_PATTERNS = [
    r'\bdear (?:customer|user|valued member|client|sir/madam)\b',
    r'\bkindly (?:click|verify|confirm|update|provide)\b',
    r'\bclick here\b',
    r'\bdo not ignore\b',
    r'\bcongratulations[,! ]+you (?:won|have been selected)\b',
    r'\blottery\b',
    r'\bgift card\b',
    r'\bcrypto(?:currency)? wallet\b',
]


def _find_matches(text: str, patterns: list[str]) -> list[str]:
    matches = []
    for pat in patterns:
        found = re.findall(pat, text, flags=re.IGNORECASE)
        for item in found:
            val = item if isinstance(item, str) else item[0]
            clean = val.strip()
            if clean and clean.lower() not in {m.lower() for m in matches}:
                matches.append(clean)
    return matches


def build_safe_preview(subject: str, content: str) -> str:
    source = subject.strip() if subject and subject.strip() else content.strip()
    single_line = re.sub(r'\s+', ' ', source)
    # Defang URLs in preview so they never appear as active links
    defanged = single_line.replace('http://', 'hxxp://').replace('https://', 'hxxps://')
    return defanged[:180] + ('...' if len(defanged) > 180 else '')


def analyze_email(content: str, subject: str = '') -> dict:
    """Analyze pasted email/message text statically for phishing indicators."""
    combined_text = f'{subject}\n{content}'.strip()
    indicators = []
    score = 0

    # 1. Urgent or threatening language
    urgency_hits = _find_matches(combined_text, URGENCY_PATTERNS)
    if urgency_hits:
        pts = min(28, 12 + (len(urgency_hits) - 1) * 6)
        score += pts
        indicators.append({
            'label': 'Urgent or Threatening Language',
            'severity': 'high' if len(urgency_hits) >= 2 else 'medium',
            'detail': f'Detected pressure/threat phrasing: {", ".join(urgency_hits[:5])}.',
        })

    # 2. Password, OTP, or sensitive credential requests
    cred_hits = _find_matches(combined_text, CREDENTIAL_OTP_PATTERNS)
    if cred_hits:
        pts = min(32, 16 + (len(cred_hits) - 1) * 6)
        score += pts
        indicators.append({
            'label': 'Credential, OTP, or Sensitive Data Request',
            'severity': 'high',
            'detail': f'Message asks for or references sensitive verification data: {", ".join(cred_hits[:5])}.',
        })

    # 3. Banking or account impersonation
    impersonation_hits = _find_matches(combined_text, BANKING_IMPERSONATION_PATTERNS)
    if impersonation_hits:
        pts = min(22, 10 + (len(impersonation_hits) - 1) * 4)
        score += pts
        indicators.append({
            'label': 'Banking, Billing, or Brand Impersonation Cue',
            'severity': 'medium',
            'detail': f'References financial or commonly spoofed entities: {", ".join(impersonation_hits[:5])}.',
        })

    # 4. Suspicious attachment references
    attachment_hits = _find_matches(combined_text, ATTACHMENT_PATTERNS)
    if attachment_hits:
        pts = min(24, 14 + (len(attachment_hits) - 1) * 5)
        score += pts
        indicators.append({
            'label': 'Suspicious Attachment or Macro Reference',
            'severity': 'high',
            'detail': f'Mentions risky attachment or file action: {", ".join(attachment_hits[:5])}.',
        })

    # 5. Unusual message patterns / generic greetings / prize lures
    unusual_hits = _find_matches(combined_text, UNUSUAL_MESSAGE_PATTERNS)
    # Excessive capitalization or exclamation marks
    letters = [c for c in combined_text if c.isalpha()]
    upper_ratio = (sum(c.isupper() for c in letters) / len(letters)) if letters else 0.0
    if unusual_hits or upper_ratio > 0.35 or combined_text.count('!') >= 4:
        score += 12
        details = []
        if unusual_hits:
            details.append(f'generic/lure phrases ({", ".join(unusual_hits[:4])})')
        if upper_ratio > 0.35:
            details.append('unusually high uppercase ratio')
        if combined_text.count('!') >= 4:
            details.append('excessive exclamation marks')
        indicators.append({
            'label': 'Unusual Social-Engineering Pattern',
            'severity': 'medium',
            'detail': 'Detected ' + '; '.join(details) + '.',
        })

    # 6. Extract URLs from email text and perform static analysis ONLY
    raw_urls = []
    for match in _URL_EXTRACT_RE.findall(combined_text):
        cleaned = match.rstrip('.,;:!?)')
        if cleaned not in raw_urls:
            raw_urls.append(cleaned)

    extracted_urls = []
    max_url_score = 0
    for url_str in raw_urls[:10]:
        try:
            url_result = analyze_url(url_str)
            extracted_urls.append({
                'url': url_result['url'],
                'defanged_url': url_result['url'].replace('http://', 'hxxp://').replace('https://', 'hxxps://'),
                'classification': url_result['classification'],
                'risk_score': url_result['risk_score'],
                'top_indicator': url_result['indicators'][0]['label'] if url_result['indicators'] else '',
            })
            max_url_score = max(max_url_score, url_result['risk_score'])
        except URLValidationError:
            continue

    if extracted_urls:
        high_or_susp = [u for u in extracted_urls if u['classification'] in ('High Risk', 'Suspicious')]
        if high_or_susp:
            score += min(30, int(round(max_url_score * 0.35)))
            indicators.append({
                'label': 'Suspicious or High-Risk Links Embedded in Email',
                'severity': 'high' if max_url_score >= 60 else 'medium',
                'detail': (
                    f'Found {len(extracted_urls)} URL(s); {len(high_or_susp)} flagged '
                    f'(highest static URL risk score: {max_url_score}/100).'
                ),
            })
        else:
            indicators.append({
                'label': 'Embedded Links Inspected Statically',
                'severity': 'low',
                'detail': f'Extracted {len(extracted_urls)} URL(s); none triggered high-risk static URL flags.',
            })

    risk_score = max(0, min(100, score))

    if risk_score >= 60:
        classification = 'High Risk'
    elif risk_score >= 30:
        classification = 'Suspicious'
    else:
        classification = 'Safe'

    if not indicators:
        indicators.append({
            'label': 'No Phishing Language Indicators Detected',
            'severity': 'safe',
            'detail': 'No urgency pressure, credential harvesting prompts, or suspicious links were found.',
        })

    if classification == 'High Risk':
        explanation = (
            f'This message scored {risk_score}/100 (High Risk). It exhibits multiple social-engineering '
            'indicators commonly found in phishing emails, such as urgency, credential/OTP requests, or risky links.'
        )
    elif classification == 'Suspicious':
        explanation = (
            f'This message scored {risk_score}/100 (Suspicious). Some phrasing, attachment cues, or links '
            'warrant independent verification before taking any action.'
        )
    else:
        explanation = (
            f'This message scored {risk_score}/100 (Safe). No strong phishing indicators were detected in '
            'the message text or extracted links.'
        )

    recommendations = []
    if classification in ('High Risk', 'Suspicious'):
        recommendations.extend([
            'Do not click links, download attachments, or reply with passwords or OTP codes.',
            'Verify the request through an official channel (e.g., open your bank or service app directly).',
            'Inspect the real sender email header address for domain mismatches or look-alike spellings.',
        ])
    else:
        recommendations.extend([
            'Verify the sender email address independently if the message asks for money or account changes.',
            'Never share one-time passcodes (OTP) or passwords via email.',
        ])

    return {
        'subject': subject.strip()[:255],
        'safe_preview': build_safe_preview(subject, content),
        'content_snippet': content.strip()[:5000],
        'extracted_urls': extracted_urls,
        'classification': classification,
        'risk_score': risk_score,
        'indicators': indicators,
        'explanation': explanation,
        'recommendations': recommendations,
    }
