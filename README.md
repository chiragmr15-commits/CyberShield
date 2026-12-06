# Cyber Shield AI

An educational, lightweight web-based cybersecurity analysis platform built with Python, Django, Bootstrap 5, SQLite, Scikit-learn, and Chart.js. Designed to run locally on Windows 11 laptops (8 GB RAM friendly) with zero paid APIs or external AI services.

## Features

1. **User Authentication & Isolation**
   - Registration, login, and POST-only logout powered by Django's built-in authentication system.
   - Protected dashboard and scanner routes (`@login_required`).
   - Strict user-scoped database queries ensuring users can only view or delete their own scan records.

2. **Security Operations Dashboard**
   - Live statistics calculated directly from SQLite records: Total URLs Scanned, Total Emails Analyzed, Total Threats Detected, Safe Scans, and Suspicious Scans.
   - Interactive **Chart.js** visualizations: Safe vs. Threat distribution doughnut chart and 7-day scanning activity bar chart.
   - Recent scan activity table and quick-access action buttons.

3. **Phishing URL Scanner (Static + Scikit-learn ML)**
   - Validates URL syntax and rejects unsupported schemes (`javascript:`, `data:`, `file:`).
   - Performs strictly **static lexical analysis** on the URL string (never visits, fetches, or executes submitted URLs).
   - Evaluates URL length, HTTPS vs. HTTP, IP-address hosts, suspicious keywords, brand impersonation cues, Punycode (`xn--`), risky TLDs, free-hosting abuse patterns, `@` redirects, subdomain depth, non-standard ports, and domain Shannon entropy.
   - Integrates a trained **Scikit-learn** phishing URL model (with a transparent rule-based fallback if the model artifact is unavailable).
   - Outputs risk score (`0–100`), classification (`Safe`, `Suspicious`, `High Risk`), detected indicators, explanation, and safety recommendations, and saves results to SQLite.

4. **Email Phishing Analyzer**
   - Analyzes pasted email subjects and bodies for urgent/threatening language, password/OTP requests, banking and brand impersonation cues, risky attachment references, and unusual social-engineering patterns.
   - Extracts embedded URLs from email text and inspects them statically without ever visiting them.
   - Saves safe defanged previews and full reports to SQLite.

5. **Password Security Checker (Local-Only)**
   - Runs **100% locally in browser memory** using JavaScript.
   - Evaluates length, uppercase/lowercase letters, digits, special symbols, common weak passwords/fragments, repeated characters, keyboard walks, and sequences.
   - Displays a visual strength meter (`Weak`, `Moderate`, `Strong`), estimated entropy, criteria checklist, and improvement suggestions.
   - **Privacy guarantee:** Passwords are never transmitted, logged, or stored in scan history.

6. **Scan History & Detail Reports**
   - Unified searchable and filterable history across URL scans and Email analyses (filter by scan type and classification).
   - Dedicated detail report views with defanged URLs and delete support.

---

## Technology Stack

- **Backend:** Python 3.13, Django 6.0
- **Database:** SQLite (`db.sqlite3`)
- **Machine Learning:** Scikit-learn, Pandas, NumPy, Joblib
- **Frontend:** HTML5, CSS3, Bootstrap 5.3, Bootstrap Icons, JavaScript, Chart.js 4.4
- **Configuration:** `python-dotenv` (`.env` environment variables)

---

## Project Structure

```text
Cyber shield project/
├── accounts/                 # User registration, login, logout, and auth tests
├── config/                   # Django project settings, URLs, WSGI/ASGI
├── ml/
│   ├── data/                 # UCI PhiUSIIL Phishing URL Dataset CSV
│   ├── models/               # Saved Scikit-learn model (.joblib) & evaluation JSON
│   ├── features.py           # 25 static lexical URL feature extractors
│   └── train_model.py        # Dataset loader, model training, and evaluation script
├── scanner/
│   ├── services/
│   │   ├── url_analyzer.py   # Static URL analysis + ML integration & fallback
│   │   ├── email_analyzer.py # Email social-engineering & static link analyzer
│   │   └── password_checker.py # Local password strength logic
│   ├── models.py             # URLScanResult and EmailScanResult ORM models
│   ├── forms.py              # Validated URL and Email scan forms
│   ├── views.py              # Dashboard, scanners, history, and detail views
│   ├── urls.py               # App URL routing
│   └── tests.py              # Automated unit & integration tests
├── static/
│   ├── css/cybershield.css   # Dark SOC theme styling
│   └── js/password_checker.js# Strictly local in-browser password analyzer
├── templates/                # Base layout, auth pages, dashboard, modules, history
├── .env.example              # Environment configuration template
├── manage.py
├── requirements.txt
└── README.md
```

---

## Installation & Setup (Windows 11)

1. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   Copy `.env.example` to `.env` (already preconfigured for local development) and set a strong `DJANGO_SECRET_KEY`:
   ```powershell
   copy .env.example .env
   ```

3. **Apply database migrations:**
   ```powershell
   python manage.py migrate
   ```

4. *(Optional)* **Re-train and evaluate the ML model:**
   ```powershell
   python ml/train_model.py
   ```

5. **Run automated tests:**
   ```powershell
   python manage.py test
   ```

6. **Start the application:**
   ```powershell
   python manage.py runserver
   ```
   Open your browser to `http://127.0.0.1:8000/`.

---

## Explanation of Detection Methods

### 1. URL Phishing Detection (Hybrid ML + Static Heuristics)
- **Dataset:** Trained on the **PhiUSIIL Phishing URL Dataset (UCI ID 967)** containing `235,795` labelled URLs (`134,850` legitimate and `100,945` phishing), split 80% training (`188,636`) / 20% testing (`47,159`) with stratification.
- **Features:** `25` purely static lexical features extracted from the URL string without making any HTTP or DNS calls (`ml/features.py`).
- **Model Evaluation (`ml/models/model_metrics.json`):**
  - **LogisticRegression (Selected, 1.8 KB):** Accuracy `0.9982`, Precision `1.0000`, Recall `0.9958`, F1-Score `0.9979`, Confusion Matrix `[[26970, 0], [84, 20105]]`.
  - **RandomForestClassifier (Baseline):** Accuracy `0.9974`, Precision `0.9998`, Recall `0.9943`, F1-Score `0.9970`, Confusion Matrix `[[26965, 5], [116, 20073]]`.
- **Transparent Fallback:** If `ml/models/url_phishing_model.joblib` is missing or cannot be loaded, the scanner automatically switches to `Rule-Based Static Analysis (ML Fallback)` and clearly labels the detection method in the UI and database.
- **Bias Guard:** Because public URL datasets often contain mostly root homepages in their legitimate class, clean HTTPS URLs with zero heuristic risk indicators are guarded against false positives caused by non-root paths (e.g., `/docs/guide`).

### 2. Email Phishing Analysis
- Uses regular-expression and lexical pattern analysis across five threat categories: urgency/threats, credential/OTP harvesting, banking/brand impersonation, risky attachment references, and unusual formatting/lures.
- Extracts embedded URLs and passes them through the static URL analyzer without visiting them.

### 3. Password Strength Checking
- Evaluates length, character diversity, approximate character-pool entropy, common weak passwords/fragments, repeated consecutive characters, sequential characters, and keyboard-walk patterns strictly inside the browser.

---

## Limitations

- **Educational Purpose:** Cyber Shield AI is an educational static-analysis tool, not a replacement for an enterprise firewall, endpoint antivirus, or live threat-intelligence gateway.
- **No Dynamic/Live Inspection:** By design, the URL scanner never visits submitted URLs, checks live SSL certificates, performs WHOIS/DNS lookups, or inspects live webpage HTML. A newly registered malicious domain with a clean-looking HTTPS URL may score low statically.
- **Email Header Scope:** The email analyzer inspects pasted message subject/body text rather than raw SMTP `SPF`/`DKIM`/`DMARC` mail server headers.
- **Local Password Checker:** Password strength checks do not query external breach databases (such as Have I Been Pwned) in order to preserve zero external network transmission.
