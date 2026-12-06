"""Local-only Password Security Checker.

SECURITY REQUIREMENTS:
- Performs all checks locally in memory only.
- NEVER stores, logs, caches, or transmits submitted passwords.
- NEVER saves password input in scan history or the database.
"""

import math
import re

COMMON_WEAK_PASSWORDS = {
    'password', 'password123', '123456', '1234567', '12345678', '123456789', '1234567890',
    'qwerty', 'qwerty123', 'qwertyuiop', 'abc123', 'admin', 'admin123', 'administrator',
    'welcome', 'welcome123', 'letmein', 'iloveyou', 'monkey', 'dragon', 'sunshine',
    'princess', 'football', 'baseball', 'passw0rd', 'root', 'toor', 'test123', 'guest',
    'default', 'changeme', '111111', '000000', '987654321', '654321', 'abcdef',
    'aaaaaa', 'trustno1', 'superman', 'shadow', 'master', '1qaz2wsx', 'zaq12wsx',
    'asdfgh', 'zxcvbn',
}

COMMON_WEAK_FRAGMENTS = (
    'password', 'passwd', 'pass', 'admin', 'qwerty', 'asdf', 'zxcv', 'letmein',
    'welcome', 'login', 'user', 'test', 'demo', 'cyber', 'shield', 'summer',
    'winter', 'spring', 'autumn', 'secret', 'master', 'dragon', 'shadow',
    'monkey', 'football', 'sunshine', 'iloveyou', 'changeme', 'default',
    'guest', 'company', 'office', 'system', 'access', 'security', 'superman',
    'batman', 'hunter', 'soccer', 'cookie', 'orange', 'flower',
)

KEYBOARD_ROWS = (
    '1234567890-=',
    '!@#$%^&*()_+',
    'qwertyuiop[]',
    "asdfghjkl;'",
    'zxcvbnm,./',
    '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/',
    'qazwsxedcrfvtgbyhnujmikolp',
    'zaq1xsw2cde3vfr4bgt5nhy6mju7',
)

_LEET_TABLE = str.maketrans({
    '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i',
    '0': 'o', '$': 's', '5': 's', '7': 't', '8': 'b',
})


def _normalize_leet(pw: str) -> str:
    return pw.lower().translate(_LEET_TABLE)


def _detect_repeated_pattern(pw: str) -> dict:
    has_char_run = bool(re.search(r'(.)\1{2,}', pw))
    has_chunk_repeat = bool(re.search(r'(.{2,4})\1+', pw))
    unique_count = len(set(pw))
    low_uniqueness = len(pw) >= 8 and (unique_count / len(pw)) <= 0.45
    return {
        'detected': has_char_run or has_chunk_repeat or low_uniqueness,
        'has_char_run': has_char_run,
        'has_chunk_repeat': has_chunk_repeat,
        'low_uniqueness': low_uniqueness,
    }


def _detect_sequential_pattern(pw: str) -> dict:
    lower = pw.lower()
    has_numeric_seq = False
    has_alpha_seq = False

    for i in range(len(lower) - 2):
        chunk = lower[i:i + 3]
        c1, c2, c3 = ord(chunk[0]), ord(chunk[1]), ord(chunk[2])
        is_step = (c2 == c1 + 1 and c3 == c2 + 1) or (c2 == c1 - 1 and c3 == c2 - 1)
        if is_step:
            if chunk.isdigit():
                has_numeric_seq = True
            elif 'a' <= chunk[0] <= 'z' and 'a' <= chunk[1] <= 'z' and 'a' <= chunk[2] <= 'z':
                has_alpha_seq = True

    return {
        'detected': has_numeric_seq or has_alpha_seq,
        'has_numeric_seq': has_numeric_seq,
        'has_alpha_seq': has_alpha_seq,
    }


def _detect_keyboard_pattern(pw: str) -> bool:
    lower = pw.lower()
    for row in KEYBOARD_ROWS:
        if len(row) < 4:
            continue
        for i in range(len(row) - 3):
            seq = row[i:i + 4]
            if seq in lower or seq[::-1] in lower:
                return True
    return False


def _detect_predictable_combo(pw: str, leet_pw: str, fragment_hits: list[str]) -> dict:
    has_year = bool(re.search(r'(?:19\d{2}|20[0-3]\d)', pw))
    has_date = bool(re.search(r'(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:\d{2}|\d{4})', pw))
    word_then_digits = bool(
        re.match(r'^[a-z]{3,}[\W_]*\d{1,4}[\W_]*$', pw, re.IGNORECASE)
        or re.match(r'^[a-z]{4,}[\W_]*\d{1,4}[\W_]*$', leet_pw, re.IGNORECASE)
    )
    digits_then_word = bool(
        re.match(r'^\d{1,4}[\W_]*[a-z]{3,}[\W_]*$', pw, re.IGNORECASE)
        or re.match(r'^\d{1,4}[\W_]*[a-z]{4,}[\W_]*$', leet_pw, re.IGNORECASE)
    )
    word_plus_short_suffix = bool(fragment_hits) and (len(pw) - len(fragment_hits[0])) <= 4
    return {
        'detected': has_year or has_date or word_then_digits or digits_then_word or word_plus_short_suffix,
        'has_year_or_date': has_year or has_date,
        'has_word_digits_shape': word_then_digits or digits_then_word or word_plus_short_suffix,
    }


def _compute_effective_length(pw: str) -> float:
    if not pw:
        return 0.0
    effective = 0.0
    for i, ch in enumerate(pw):
        if i >= 2 and ch == pw[i - 1] == pw[i - 2]:
            effective += 0.2
        elif i >= 1 and ch == pw[i - 1]:
            effective += 0.5
        else:
            effective += 1.0
    unique_ratio = len(set(pw)) / len(pw)
    if len(pw) >= 6 and unique_ratio < 0.6:
        effective *= max(0.4, unique_ratio * 1.25)
    return effective


def evaluate_password_strength(password: str) -> dict:
    """Evaluate password strength in memory without storing or logging the input."""
    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    lower_pw = password.lower()
    leet_pw = _normalize_leet(password)

    is_exact_common = (
        lower_pw in COMMON_WEAK_PASSWORDS
        or (length <= 14 and leet_pw in COMMON_WEAK_PASSWORDS)
    )
    weak_fragment_hits = [
        frag for frag in COMMON_WEAK_FRAGMENTS
        if frag in lower_pw or (len(frag) >= 5 and frag in leet_pw)
    ]
    repeat_info = _detect_repeated_pattern(password)
    seq_info = _detect_sequential_pattern(password)
    has_keyboard = _detect_keyboard_pattern(password)
    combo_info = _detect_predictable_combo(password, leet_pw, weak_fragment_hits)

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_special:
        pool += 32

    entropy_value = 0.0
    if pool > 0 and length > 0:
        eff_len = _compute_effective_length(password)
        raw_adjusted = eff_len * math.log2(pool)
        multiplier = 1.0
        if weak_fragment_hits:
            multiplier *= 0.55
        if repeat_info['detected']:
            multiplier *= 0.65
        if seq_info['detected']:
            multiplier *= 0.60
        if has_keyboard:
            multiplier *= 0.55
        if combo_info['detected']:
            multiplier *= 0.70
        multiplier = max(0.20, multiplier)
        entropy_value = raw_adjusted * multiplier
        if is_exact_common:
            entropy_value = min(entropy_value, 8.0)

    entropy_bits = round(entropy_value, 1)

    if length >= 16:
        length_score = 32
    elif length >= 14:
        length_score = 28
    elif length >= 12:
        length_score = 24
    elif length >= 10:
        length_score = 16
    elif length >= 8:
        length_score = 10
    elif length >= 6:
        length_score = 4
    else:
        length_score = 0

    variety_score = (
        (10 if has_lower else 0)
        + (10 if has_upper else 0)
        + (10 if has_digit else 0)
        + (12 if has_special else 0)
    )
    if length < 8:
        variety_score = int(variety_score * 0.45 + 0.5)

    unique_count = len(set(password))
    unique_ratio = (unique_count / length) if length > 0 else 0.0
    if length >= 12 and unique_count >= 10 and unique_ratio >= 0.7:
        uniqueness_score = 26
    elif length >= 10 and unique_count >= 8 and unique_ratio >= 0.65:
        uniqueness_score = 20
    elif length >= 8 and unique_count >= 6:
        uniqueness_score = 12
    elif length > 0 and unique_count >= 4:
        uniqueness_score = 5
    else:
        uniqueness_score = 0

    score = length_score + variety_score + uniqueness_score

    penalties = []
    score_cap = 100

    if is_exact_common:
        score_cap = min(score_cap, 15)
        penalties.append('Matches a widely known common password or simple character substitution.')
    elif weak_fragment_hits:
        score -= 24
        score_cap = min(score_cap, 42 if (length < 12 or combo_info['detected']) else 54)
        penalties.append(f'Contains a common dictionary or predictable word ("{weak_fragment_hits[0]}").')

    if repeat_info['detected']:
        score -= 18
        score_cap = min(score_cap, 58)
        if repeat_info['has_char_run']:
            penalties.append('Contains 3 or more repeated consecutive characters (e.g., "aaaaa" or "111").')
        elif repeat_info['has_chunk_repeat']:
            penalties.append('Contains a repeated character sequence (e.g., "ababab" or "1212").')
        else:
            penalties.append('Uses very few unique characters across its length.')

    if seq_info['detected']:
        score -= 18
        score_cap = min(score_cap, 58)
        if seq_info['has_numeric_seq'] and seq_info['has_alpha_seq']:
            penalties.append('Contains sequential number and letter runs (e.g., "123456" and "abcdef").')
        elif seq_info['has_numeric_seq']:
            penalties.append('Contains sequential number patterns (e.g., "123456" or "654321").')
        else:
            penalties.append('Contains sequential alphabetical patterns (e.g., "abcdef" or "zyx").')

    if has_keyboard:
        score -= 20
        score_cap = min(score_cap, 52)
        penalties.append('Contains an adjacent keyboard pattern (e.g., "qwerty", "asdf", or "1qaz").')

    if combo_info['detected']:
        score -= 16
        score_cap = min(score_cap, 62)
        if combo_info['has_year_or_date']:
            penalties.append('Includes a predictable year or date pattern (e.g., 1998, 2024, or DDMMYYYY).')
        else:
            penalties.append('Follows a predictable Word + Digits/Symbol combination.')

    if length < 12:
        score_cap = min(score_cap, 72)

    score = max(0, min(score_cap, score))

    if score >= 75 and entropy_value < 55:
        score = 68

    if length == 0:
        classification = 'Waiting'
    elif length < 8 or is_exact_common or score < 45:
        classification = 'Weak'
    elif score < 75 or length < 12 or penalties:
        classification = 'Moderate'
        score = min(score, 74)
    else:
        classification = 'Strong'

    suggestions = []
    if length > 0:
        if length < 8:
            suggestions.append('Use at least 12 characters—short passwords under 8 characters are cracked rapidly.')
        elif length < 12:
            suggestions.append('Extend length to 12–16+ characters for stronger brute-force resistance.')
        if not has_upper:
            suggestions.append('Add uppercase letters (A–Z) in unpredictable positions.')
        if not has_lower:
            suggestions.append('Add lowercase letters (a–z) mixed throughout.')
        if not has_digit:
            suggestions.append('Include numbers (0–9) outside of trailing sequences or years.')
        if not has_special:
            suggestions.append('Include special characters (such as !, @, #, $, %, ^, &).')
        if is_exact_common or weak_fragment_hits:
            suggestions.append('Replace common words and predictable substitutions (like @ for a or 0 for o) with unrelated random words or characters.')
        if repeat_info['detected']:
            suggestions.append('Eliminate repeated characters or chunks (such as "aaa" or "abab") to increase unpredictability.')
        if seq_info['detected']:
            suggestions.append('Remove ascending or descending sequences (such as "123456" or "abcdef").')
        if has_keyboard:
            suggestions.append('Avoid adjacent keyboard walks (such as "qwerty", "asdf", or "1qaz").')
        if combo_info['detected']:
            suggestions.append('Avoid predictable Word + Year/Digits formats; mix symbols and digits randomly between unrelated words.')
        if not suggestions:
            suggestions.append('Strong composition! Use a unique password per service and enable multi-factor authentication (MFA).')

    checks = [
        {
            'label': 'Minimum length (12+ chars)',
            'passed': length >= 12,
            'detail': '0 chars' if length == 0 else f'{length} chars (Strong)' if length >= 12 else f'{length} chars (Min 8 met, 12+ ideal)' if length >= 8 else f'{length} chars (Too short)',
        },
        {'label': 'Uppercase letters (A–Z)', 'passed': has_upper, 'detail': 'Included' if has_upper else 'Missing'},
        {'label': 'Lowercase letters (a–z)', 'passed': has_lower, 'detail': 'Included' if has_lower else 'Missing'},
        {'label': 'Numbers (0–9)', 'passed': has_digit, 'detail': 'Included' if has_digit else 'Missing'},
        {'label': 'Special characters (!@#$...)', 'passed': has_special, 'detail': 'Included' if has_special else 'Missing'},
        {
            'label': 'No common weak patterns',
            'passed': length > 0 and not is_exact_common and not weak_fragment_hits and not combo_info['detected'],
            'detail': 'Pending' if length == 0 else 'Weak/predictable pattern' if (is_exact_common or weak_fragment_hits or combo_info['detected']) else 'None detected',
        },
        {
            'label': 'No repeated characters',
            'passed': length > 0 and not repeat_info['detected'],
            'detail': 'Pending' if length == 0 else 'Repetition found' if repeat_info['detected'] else 'None detected',
        },
        {
            'label': 'No sequential characters',
            'passed': length > 0 and not seq_info['detected'],
            'detail': 'Pending' if length == 0 else 'Sequence found' if seq_info['detected'] else 'None detected',
        },
        {
            'label': 'No keyboard patterns',
            'passed': length > 0 and not has_keyboard,
            'detail': 'Pending' if length == 0 else 'Keyboard walk found' if has_keyboard else 'None detected',
        },
    ]

    return {
        'classification': classification,
        'score': score,
        'length': length,
        'entropy_bits': entropy_bits,
        'checks': checks,
        'penalties': penalties,
        'suggestions': suggestions,
    }
