(function () {
  const COMMON_WEAK = new Set([
    'password', 'password123', '123456', '1234567', '12345678', '123456789', '1234567890',
    'qwerty', 'qwerty123', 'qwertyuiop', 'abc123', 'admin', 'admin123', 'administrator',
    'welcome', 'welcome123', 'letmein', 'iloveyou', 'monkey', 'dragon', 'sunshine',
    'princess', 'football', 'baseball', 'passw0rd', 'root', 'toor', 'test123', 'guest',
    'default', 'changeme', '111111', '000000', '987654321', '654321', 'abcdef',
    'aaaaaa', 'trustno1', 'superman', 'shadow', 'master', '1qaz2wsx', 'zaq12wsx',
    'asdfgh', 'zxcvbn'
  ]);

  const WEAK_FRAGMENTS = [
    'password', 'passwd', 'pass', 'admin', 'qwerty', 'asdf', 'zxcv', 'letmein',
    'welcome', 'login', 'user', 'test', 'demo', 'cyber', 'shield', 'summer',
    'winter', 'spring', 'autumn', 'secret', 'master', 'dragon', 'shadow',
    'monkey', 'football', 'sunshine', 'iloveyou', 'changeme', 'default',
    'guest', 'company', 'office', 'system', 'access', 'security', 'superman',
    'batman', 'hunter', 'soccer', 'cookie', 'orange', 'flower'
  ];

  const KEYBOARD_ROWS = [
    '1234567890-=',
    '!@#$%^&*()_+',
    'qwertyuiop[]',
    "asdfghjkl;'",
    'zxcvbnm,./',
    '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/',
    'qazwsxedcrfvtgbyhnujmikolp',
    'zaq1xsw2cde3vfr4bgt5nhy6mju7'
  ];

  function normalizeLeet(pw) {
    const map = {
      '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i',
      '0': 'o', '$': 's', '5': 's', '7': 't', '8': 'b'
    };
    return pw.toLowerCase().replace(/[@431!0$578]/g, (ch) => map[ch] || ch);
  }

  function detectRepeatedPattern(pw) {
    const hasCharRun = /(.)\1{2,}/.test(pw);
    const hasChunkRepeat = /(.{2,4})\1+/.test(pw);
    const uniqueCount = new Set(pw).size;
    const lowUniqueness = pw.length >= 8 && (uniqueCount / pw.length) <= 0.45;
    return {
      detected: hasCharRun || hasChunkRepeat || lowUniqueness,
      hasCharRun,
      hasChunkRepeat,
      lowUniqueness
    };
  }

  function detectSequentialPattern(pw) {
    const lower = pw.toLowerCase();
    let hasNumericSeq = false;
    let hasAlphaSeq = false;

    for (let i = 0; i <= lower.length - 3; i++) {
      const slice = lower.slice(i, i + 3);
      if (/^[0-9]{3}$/.test(slice)) {
        const c1 = slice.charCodeAt(0);
        const c2 = slice.charCodeAt(1);
        const c3 = slice.charCodeAt(2);
        if ((c2 === c1 + 1 && c3 === c2 + 1) || (c2 === c1 - 1 && c3 === c2 - 1)) {
          hasNumericSeq = true;
        }
      } else if (/^[a-z]{3}$/.test(slice)) {
        const c1 = slice.charCodeAt(0);
        const c2 = slice.charCodeAt(1);
        const c3 = slice.charCodeAt(2);
        if ((c2 === c1 + 1 && c3 === c2 + 1) || (c2 === c1 - 1 && c3 === c2 - 1)) {
          hasAlphaSeq = true;
        }
      }
    }

    return {
      detected: hasNumericSeq || hasAlphaSeq,
      hasNumericSeq,
      hasAlphaSeq
    };
  }

  function detectKeyboardPattern(pw) {
    const lower = pw.toLowerCase();
    for (const row of KEYBOARD_ROWS) {
      if (row.length < 4) continue;
      for (let i = 0; i <= row.length - 4; i++) {
        const seq = row.slice(i, i + 4);
        const rev = seq.split('').reverse().join('');
        if (lower.includes(seq) || lower.includes(rev)) {
          return true;
        }
      }
    }
    return false;
  }

  function detectPredictableCombo(pw, leetPw, fragmentHits) {
    const hasYear = /(?:19\d{2}|20[0-3]\d)/.test(pw);
    const hasDate = /(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:\d{2}|\d{4})/.test(pw);
    const wordThenDigits =
      /^[a-z]{3,}[\W_]*\d{1,4}[\W_]*$/i.test(pw) ||
      /^[a-z]{4,}[\W_]*\d{1,4}[\W_]*$/i.test(leetPw);
    const digitsThenWord =
      /^\d{1,4}[\W_]*[a-z]{3,}[\W_]*$/i.test(pw) ||
      /^\d{1,4}[\W_]*[a-z]{4,}[\W_]*$/i.test(leetPw);
    const wordPlusShortSuffix =
      fragmentHits.length > 0 && (pw.length - fragmentHits[0].length) <= 4;
    return {
      detected: hasYear || hasDate || wordThenDigits || digitsThenWord || wordPlusShortSuffix,
      hasYearOrDate: hasYear || hasDate,
      hasWordDigitsShape: wordThenDigits || digitsThenWord || wordPlusShortSuffix
    };
  }

  function computeEffectiveLength(pw) {
    if (!pw) return 0;
    let effective = 0;
    for (let i = 0; i < pw.length; i++) {
      if (i >= 2 && pw[i] === pw[i - 1] && pw[i] === pw[i - 2]) {
        effective += 0.2;
      } else if (i >= 1 && pw[i] === pw[i - 1]) {
        effective += 0.5;
      } else {
        effective += 1.0;
      }
    }
    const uniqueRatio = new Set(pw).size / pw.length;
    if (pw.length >= 6 && uniqueRatio < 0.6) {
      effective *= Math.max(0.4, uniqueRatio * 1.25);
    }
    return effective;
  }

  function evaluatePasswordLocally(password) {
    const length = password.length;
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasDigit = /[0-9]/.test(password);
    const hasSpecial = /[^A-Za-z0-9]/.test(password);

    const lower = password.toLowerCase();
    const leetLower = normalizeLeet(password);

    const isExactCommon =
      COMMON_WEAK.has(lower) || (length <= 14 && COMMON_WEAK.has(leetLower));

    const fragmentHits = WEAK_FRAGMENTS.filter((frag) => {
      if (lower.includes(frag)) return true;
      return frag.length >= 5 && leetLower.includes(frag);
    });

    const repeatInfo = detectRepeatedPattern(password);
    const seqInfo = detectSequentialPattern(password);
    const hasKeyboard = detectKeyboardPattern(password);
    const comboInfo = detectPredictableCombo(password, leetLower, fragmentHits);

    // Character pool and pattern-aware effective entropy
    let pool = 0;
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSpecial) pool += 32;

    let entropyValue = 0.0;
    if (pool > 0 && length > 0) {
      const effectiveLen = computeEffectiveLength(password);
      let rawAdjusted = effectiveLen * Math.log2(pool);
      let multiplier = 1.0;
      if (fragmentHits.length > 0) multiplier *= 0.55;
      if (repeatInfo.detected) multiplier *= 0.65;
      if (seqInfo.detected) multiplier *= 0.60;
      if (hasKeyboard) multiplier *= 0.55;
      if (comboInfo.detected) multiplier *= 0.70;
      multiplier = Math.max(0.20, multiplier);
      entropyValue = rawAdjusted * multiplier;
      if (isExactCommon) {
        entropyValue = Math.min(entropyValue, 8.0);
      }
    }
    const entropyBits = entropyValue.toFixed(1);

    // Length points (max 32)
    let lengthScore = 0;
    if (length >= 16) lengthScore = 32;
    else if (length >= 14) lengthScore = 28;
    else if (length >= 12) lengthScore = 24;
    else if (length >= 10) lengthScore = 16;
    else if (length >= 8) lengthScore = 10;
    else if (length >= 6) lengthScore = 4;

    // Character variety (max 42), scaled down for short passwords (< 8 chars)
    let varietyScore = 0;
    if (hasLower) varietyScore += 10;
    if (hasUpper) varietyScore += 10;
    if (hasDigit) varietyScore += 10;
    if (hasSpecial) varietyScore += 12;
    if (length < 8) {
      varietyScore = Math.round(varietyScore * 0.45);
    }

    // Uniqueness quality (max 26)
    const uniqueCount = new Set(password).size;
    const uniqueRatio = length > 0 ? uniqueCount / length : 0;
    let uniquenessScore = 0;
    if (length >= 12 && uniqueCount >= 10 && uniqueRatio >= 0.7) uniquenessScore = 26;
    else if (length >= 10 && uniqueCount >= 8 && uniqueRatio >= 0.65) uniquenessScore = 20;
    else if (length >= 8 && uniqueCount >= 6) uniquenessScore = 12;
    else if (length > 0 && uniqueCount >= 4) uniquenessScore = 5;

    let score = lengthScore + varietyScore + uniquenessScore;

    const penalties = [];
    let scoreCap = 100;

    if (isExactCommon) {
      scoreCap = Math.min(scoreCap, 15);
      penalties.push('Matches a widely known common password or simple character substitution.');
    } else if (fragmentHits.length > 0) {
      score -= 24;
      scoreCap = Math.min(scoreCap, (length < 12 || comboInfo.detected) ? 42 : 54);
      penalties.push(`Contains a common dictionary or predictable word ("${fragmentHits[0]}").`);
    }

    if (repeatInfo.detected) {
      score -= 18;
      scoreCap = Math.min(scoreCap, 58);
      if (repeatInfo.hasCharRun) {
        penalties.push('Contains 3 or more repeated consecutive characters (e.g., "aaaaa" or "111").');
      } else if (repeatInfo.hasChunkRepeat) {
        penalties.push('Contains a repeated character sequence (e.g., "ababab" or "1212").');
      } else {
        penalties.push('Uses very few unique characters across its length.');
      }
    }

    if (seqInfo.detected) {
      score -= 18;
      scoreCap = Math.min(scoreCap, 58);
      if (seqInfo.hasNumericSeq && seqInfo.hasAlphaSeq) {
        penalties.push('Contains sequential number and letter runs (e.g., "123456" and "abcdef").');
      } else if (seqInfo.hasNumericSeq) {
        penalties.push('Contains sequential number patterns (e.g., "123456" or "654321").');
      } else {
        penalties.push('Contains sequential alphabetical patterns (e.g., "abcdef" or "zyx").');
      }
    }

    if (hasKeyboard) {
      score -= 20;
      scoreCap = Math.min(scoreCap, 52);
      penalties.push('Contains an adjacent keyboard pattern (e.g., "qwerty", "asdf", or "1qaz").');
    }

    if (comboInfo.detected) {
      score -= 16;
      scoreCap = Math.min(scoreCap, 62);
      if (comboInfo.hasYearOrDate) {
        penalties.push('Includes a predictable year or date pattern (e.g., 1998, 2024, or DDMMYYYY).');
      } else {
        penalties.push('Follows a predictable Word + Digits/Symbol combination.');
      }
    }

    if (length < 12) {
      scoreCap = Math.min(scoreCap, 72);
    }

    score = Math.max(0, Math.min(scoreCap, score));

    // Keep entropy and score logically consistent
    if (score >= 75 && entropyValue < 55) {
      score = 68;
    }

    let classification = 'Waiting';
    if (length === 0) {
      classification = 'Waiting';
    } else if (length < 8 || isExactCommon || score < 45) {
      classification = 'Weak';
    } else if (score < 75 || length < 12 || penalties.length > 0) {
      classification = 'Moderate';
      score = Math.min(score, 74);
    } else {
      classification = 'Strong';
    }

    // Specific, deduplicated suggestions
    const suggestionSet = new Set();
    if (length > 0) {
      if (length < 8) {
        suggestionSet.add('Use at least 12 characters—short passwords under 8 characters are cracked rapidly.');
      } else if (length < 12) {
        suggestionSet.add('Extend length to 12–16+ characters for stronger brute-force resistance.');
      }
      if (!hasUpper) suggestionSet.add('Add uppercase letters (A–Z) in unpredictable positions.');
      if (!hasLower) suggestionSet.add('Add lowercase letters (a–z) mixed throughout.');
      if (!hasDigit) suggestionSet.add('Include numbers (0–9) outside of trailing sequences or years.');
      if (!hasSpecial) suggestionSet.add('Include special characters (such as !, @, #, $, %, ^, &).');
      if (isExactCommon || fragmentHits.length > 0) {
        suggestionSet.add('Replace common words and predictable substitutions (like @ for a or 0 for o) with unrelated random words or characters.');
      }
      if (repeatInfo.detected) {
        suggestionSet.add('Eliminate repeated characters or chunks (such as "aaa" or "abab") to increase unpredictability.');
      }
      if (seqInfo.detected) {
        suggestionSet.add('Remove ascending or descending sequences (such as "123456" or "abcdef").');
      }
      if (hasKeyboard) {
        suggestionSet.add('Avoid adjacent keyboard walks (such as "qwerty", "asdf", or "1qaz").');
      }
      if (comboInfo.detected) {
        suggestionSet.add('Avoid predictable Word + Year/Digits formats; mix symbols and digits randomly between unrelated words.');
      }
      if (suggestionSet.size === 0) {
        suggestionSet.add('Strong composition! Use a unique password per service and enable multi-factor authentication (MFA).');
      }
    }

    const checks = [
      {
        label: 'Minimum length (12+ chars)',
        passed: length >= 12,
        detail: length === 0 ? '0 chars' : length >= 12 ? `${length} chars (Strong)` : length >= 8 ? `${length} chars (Min 8 met, 12+ ideal)` : `${length} chars (Too short)`
      },
      {
        label: 'Uppercase letters (A–Z)',
        passed: hasUpper,
        detail: hasUpper ? 'Included' : 'Missing'
      },
      {
        label: 'Lowercase letters (a–z)',
        passed: hasLower,
        detail: hasLower ? 'Included' : 'Missing'
      },
      {
        label: 'Numbers (0–9)',
        passed: hasDigit,
        detail: hasDigit ? 'Included' : 'Missing'
      },
      {
        label: 'Special characters (!@#$...)',
        passed: hasSpecial,
        detail: hasSpecial ? 'Included' : 'Missing'
      },
      {
        label: 'No common weak patterns',
        passed: length > 0 && !isExactCommon && fragmentHits.length === 0 && !comboInfo.detected,
        detail: length === 0 ? 'Pending' : (isExactCommon || fragmentHits.length > 0 || comboInfo.detected) ? 'Weak/predictable pattern' : 'None detected'
      },
      {
        label: 'No repeated characters',
        passed: length > 0 && !repeatInfo.detected,
        detail: length === 0 ? 'Pending' : repeatInfo.detected ? 'Repetition found' : 'None detected'
      },
      {
        label: 'No sequential characters',
        passed: length > 0 && !seqInfo.detected,
        detail: length === 0 ? 'Pending' : seqInfo.detected ? 'Sequence found' : 'None detected'
      },
      {
        label: 'No keyboard patterns',
        passed: length > 0 && !hasKeyboard,
        detail: length === 0 ? 'Pending' : hasKeyboard ? 'Keyboard walk found' : 'None detected'
      }
    ];

    return {
      classification,
      score,
      length,
      entropyBits,
      checks,
      penalties,
      suggestions: Array.from(suggestionSet)
    };
  }

  const input = document.getElementById('localPasswordInput');
  const toggleBtn = document.getElementById('togglePasswordBtn');
  const clearBtn = document.getElementById('clearPasswordBtn');
  const meterBar = document.getElementById('strengthMeterBar');
  const badge = document.getElementById('strengthBadge');
  const scoreText = document.getElementById('strengthScoreText');
  const entropyText = document.getElementById('entropyText');
  const lengthText = document.getElementById('lengthText');
  const checksList = document.getElementById('passwordChecksList');
  const penaltiesBox = document.getElementById('passwordPenaltiesBox');
  const penaltiesList = document.getElementById('passwordPenaltiesList');
  const suggestionsList = document.getElementById('passwordSuggestionsList');
  const form = document.getElementById('localPasswordForm');

  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      renderAnalysis();
    });
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderAnalysis() {
    const val = input ? input.value : '';
    const res = evaluatePasswordLocally(val);

    scoreText.textContent = `${res.score}/100`;
    entropyText.textContent = `${res.entropyBits} bits`;
    lengthText.textContent = `${res.length} chars`;
    meterBar.style.width = `${res.score}%`;
    meterBar.className = 'h-100';

    if (res.classification === 'Strong') {
      meterBar.classList.add('bg-success');
      badge.className = 'badge-classification badge-safe fs-6';
      badge.innerHTML = '<i class="bi bi-shield-check"></i> Strong';
    } else if (res.classification === 'Moderate') {
      meterBar.classList.add('bg-warning');
      badge.className = 'badge-classification badge-suspicious fs-6';
      badge.innerHTML = '<i class="bi bi-exclamation-triangle-fill"></i> Moderate';
    } else if (res.classification === 'Weak') {
      meterBar.classList.add('bg-danger');
      badge.className = 'badge-classification badge-high-risk fs-6';
      badge.innerHTML = '<i class="bi bi-shield-x"></i> Weak';
    } else {
      meterBar.classList.add('bg-secondary');
      badge.className = 'badge-classification badge-info-cyber fs-6';
      badge.innerHTML = '<i class="bi bi-key"></i> Enter a password';
    }

    checksList.innerHTML = res.checks.map((c) => `
      <div class="col-12 col-md-6">
        <div class="indicator-item d-flex justify-content-between align-items-center gap-2 h-100">
          <span class="small d-flex align-items-center">
            <i class="bi ${c.passed ? 'bi-check-circle-fill text-success' : 'bi-x-circle-fill text-secondary'} me-2 flex-shrink-0"></i>
            <span>${escapeHtml(c.label)}</span>
          </span>
          <span class="small text-end ${c.passed ? 'text-success' : 'text-secondary'}">${escapeHtml(c.detail)}</span>
        </div>
      </div>
    `).join('');

    if (res.penalties.length > 0 && val.length > 0) {
      penaltiesBox.classList.remove('d-none');
      penaltiesList.innerHTML = res.penalties.map((p) => `<li class="mb-1">${escapeHtml(p)}</li>`).join('');
    } else {
      penaltiesBox.classList.add('d-none');
      penaltiesList.innerHTML = '';
    }

    if (val.length === 0) {
      suggestionsList.innerHTML = '<li>Start typing a password above to receive local strength analysis and recommendations.</li>';
    } else {
      suggestionsList.innerHTML = res.suggestions.map((s) => `<li class="mb-1">${escapeHtml(s)}</li>`).join('');
    }
  }

  if (input) {
    input.addEventListener('input', renderAnalysis);
  }

  if (toggleBtn && input) {
    toggleBtn.addEventListener('click', function () {
      const isHidden = input.type === 'password';
      input.type = isHidden ? 'text' : 'password';
      toggleBtn.innerHTML = isHidden ? '<i class="bi bi-eye-slash"></i> Hide' : '<i class="bi bi-eye"></i> Show';
    });
  }

  if (clearBtn && input) {
    clearBtn.addEventListener('click', function () {
      input.value = '';
      if (input.type !== 'password') {
        input.type = 'password';
        if (toggleBtn) {
          toggleBtn.innerHTML = '<i class="bi bi-eye"></i> Show';
        }
      }
      renderAnalysis();
      input.focus();
    });
  }

  renderAnalysis();
})();
