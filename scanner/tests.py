import json
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from scanner.models import EmailScanResult, URLScanResult
from scanner.services.password_checker import evaluate_password_strength
from scanner.services.url_analyzer import URLValidationError, analyze_url


class URLAnalyzerServiceTests(TestCase):
    def test_safe_urls_and_long_google_search_urls_classify_as_safe(self):
        long_google_search = (
            'https://www.google.com/search?q=what+is+phishing+and+paypal+login'
            '&oq=what+is+phishing&gs_lcrp=EgZjaHJvbWUyBggAEEUYOTIHCAEQABiABDIHCAIQABiAB'
            'DIHCAMQABiABNIBCDQ5MjRqMGo3qAIAsAIA&sourceid=chrome&ie=UTF-8'
        )
        encoded_wiki = 'https://en.wikipedia.org/wiki/Python_%28programming_language%29'
        for url in [
            'https://www.google.com',
            long_google_search,
            encoded_wiki,
            'https://github.com/django/django',
            'https://docs.python.org/3/library/urllib.parse.html',
        ]:
            res = analyze_url(url)
            self.assertEqual(res['classification'], 'Safe', f'Failed for {url}: {res}')
            self.assertLess(res['risk_score'], 30)

    def test_suspicious_http_and_encoded_path_urls(self):
        http_res = analyze_url('http://example.com')
        self.assertEqual(http_res['classification'], 'Suspicious')
        self.assertGreaterEqual(http_res['risk_score'], 30)
        self.assertLess(http_res['risk_score'], 60)

        enc_res = analyze_url('https://example.com/user/%2540admin%00/profile')
        self.assertIn(enc_res['classification'], ('Suspicious', 'High Risk'))
        self.assertTrue(any('encoding' in ind['label'].lower() for ind in enc_res['indicators']))

    def test_high_risk_phishing_patterns(self):
        for url in [
            'http://192.168.1.10/login.php',
            'https://paypal-security-verify.tk/account/signin',
            'https://login.verify.paypal.evil-domain.com/signin',
            'http://login-verify@evil.xyz/update?otp=1',
        ]:
            res = analyze_url(url)
            self.assertEqual(res['classification'], 'High Risk', f'Failed for {url}: {res}')
            self.assertGreaterEqual(res['risk_score'], 60)

    def test_invalid_urls_rejected(self):
        for bad in ['', 'not a url', 'javascript:alert(1)', 'file:///etc/passwd', 'https://']:
            with self.assertRaises(URLValidationError):
                analyze_url(bad)

    def test_transparent_rule_based_fallback_when_model_unavailable(self):
        with patch('scanner.services.url_analyzer.load_ml_bundle', return_value=None):
            res = analyze_url('http://192.168.1.10/paypal/login')
            self.assertIsNone(res['ml_probability'])
            self.assertIn('Fallback', res['detection_method'])
            self.assertEqual(res['classification'], 'High Risk')

    def test_long_url_saved_and_displayed_safely(self):
        user = User.objects.create_user(username='urltester', password='StrongPass#2026!')
        self.client.force_login(user)
        long_url = (
            'https://www.google.com/search?q=python+django+cybersecurity+analysis'
            '&oq=python+django&sourceid=chrome&ie=UTF-8&rlz=1C1CHBF_enUS1000'
        )
        resp = self.client.post(reverse('scanner:url_scanner'), {'url': long_url})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'hxxps://www.google.com/search?')
        self.assertContains(resp, 'Safe')
        saved = URLScanResult.objects.get(user=user)
        self.assertEqual(saved.url, long_url)
        self.assertEqual(saved.classification, 'Safe')


class PasswordCheckerServiceTests(TestCase):
    def test_short_and_common_weak_passwords(self):
        for pw in ['a', 'A1!b', '123456', 'password', 'qwerty123', 'P@ssw0rd!23']:
            res = evaluate_password_strength(pw)
            self.assertEqual(res['classification'], 'Weak', f'Expected Weak for {pw}: {res}')
            self.assertLess(res['score'], 45)
            self.assertGreaterEqual(len(res['suggestions']), 1)

    def test_mixed_char_predictable_patterns_do_not_score_strong(self):
        for pw in ['Qwerty123!@#', 'Summer2024!', 'Welcome@2025', 'Admin#123456']:
            res = evaluate_password_strength(pw)
            self.assertNotEqual(res['classification'], 'Strong', f'Should not be Strong: {pw}')
            self.assertLess(res['score'], 65)
            self.assertTrue(res['penalties'], f'Expected pattern warnings for {pw}')

    def test_sequential_and_repeated_patterns_detected(self):
        seq_num = evaluate_password_strength('Xy9#123456!k')
        self.assertTrue(any('sequential number' in p.lower() for p in seq_num['penalties']))
        self.assertNotEqual(seq_num['classification'], 'Strong')

        seq_alpha = evaluate_password_strength('9#abcdef!Kp2')
        self.assertTrue(any('sequential alphabetical' in p.lower() for p in seq_alpha['penalties']))
        self.assertNotEqual(seq_alpha['classification'], 'Strong')

        rep = evaluate_password_strength('aaaaa11111!!')
        self.assertEqual(rep['classification'], 'Weak')
        self.assertTrue(any('repeated' in p.lower() for p in rep['penalties']))
        self.assertLess(rep['entropy_bits'], 35.0)

        kbd = evaluate_password_strength('9#qwerty!Kp2')
        self.assertTrue(any('keyboard' in p.lower() for p in kbd['penalties']))
        self.assertNotEqual(kbd['classification'], 'Strong')

    def test_moderate_and_strong_passwords_and_entropy_consistency(self):
        mod = evaluate_password_strength('k9#mP2xL7qR')
        self.assertEqual(mod['classification'], 'Moderate')
        self.assertGreaterEqual(mod['score'], 45)
        self.assertLess(mod['score'], 75)

        strong = evaluate_password_strength('V7!kP9#mQ2$zL4@xR8')
        self.assertEqual(strong['classification'], 'Strong')
        self.assertGreaterEqual(strong['score'], 90)
        self.assertGreater(strong['entropy_bits'], 90.0)
        self.assertEqual(len(strong['checks']), 9)
        self.assertTrue(all(c['passed'] for c in strong['checks']))
        self.assertEqual(len(strong['suggestions']), len(set(strong['suggestions'])))

    def test_password_checker_privacy_and_ui_invariants(self):
        from pathlib import Path
        from django.conf import settings

        js_path = Path(settings.BASE_DIR) / 'static' / 'js' / 'password_checker.js'
        js_src = js_path.read_text(encoding='utf-8')
        for forbidden in ['localStorage', 'sessionStorage', 'document.cookie', 'fetch(', 'XMLHttpRequest', 'console.log']:
            self.assertNotIn(forbidden, js_src)

        self.client.force_login(User.objects.create_user(username='pwtester', password='StrongPass#2026!'))
        resp = self.client.get(reverse('scanner:password_checker'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'id="localPasswordInput"')
        self.assertContains(resp, 'id="clearPasswordBtn"')
        self.assertContains(resp, 'not a standalone guarantee of password security')
        self.assertNotContains(resp, 'name="password"')


class ScannerViewsAndIsolationTests(TestCase):
    def setUp(self):
        self.user_a = User.objects.create_user(
            username='alice', email='alice@example.com', password='StrongPass#2026!'
        )
        self.user_b = User.objects.create_user(
            username='bob', email='bob@example.com', password='StrongPass#2026!'
        )

    def test_url_scanner_email_analyzer_history_and_dashboard_stats(self):
        self.client.force_login(self.user_a)

        # 1. Scan a safe URL
        r1 = self.client.post(reverse('scanner:url_scanner'), {'url': 'https://docs.python.org/3/'})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(URLScanResult.objects.filter(user=self.user_a).count(), 1)

        # 2. Scan a high-risk URL
        r2 = self.client.post(
            reverse('scanner:url_scanner'),
            {'url': 'http://192.168.1.45/paypal-verify-otp/signin.php'},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(URLScanResult.objects.filter(user=self.user_a).count(), 2)

        # 3. Invalid URL returns form error and does not save
        r_bad = self.client.post(reverse('scanner:url_scanner'), {'url': 'javascript:alert(1)'})
        self.assertEqual(r_bad.status_code, 200)
        self.assertEqual(URLScanResult.objects.filter(user=self.user_a).count(), 2)

        # 4. Analyze phishing email
        r_email = self.client.post(
            reverse('scanner:email_analyzer'),
            {
                'subject': 'URGENT: Account Suspended',
                'content': (
                    'Dear Customer, your PayPal bank account will be suspended within 24 hours. '
                    'Confirm your password and OTP immediately at http://paypal-verify.tk/login '
                    'or open attached invoice.zip.'
                ),
            },
        )
        self.assertEqual(r_email.status_code, 200)
        email_rec = EmailScanResult.objects.get(user=self.user_a)
        self.assertEqual(email_rec.classification, 'High Risk')
        self.assertTrue(len(email_rec.extracted_urls) >= 1)

        # 5. Password checker page loads and input has no name attribute
        pw_resp = self.client.get(reverse('scanner:password_checker'))
        self.assertEqual(pw_resp.status_code, 200)
        self.assertContains(pw_resp, 'id="localPasswordInput"')
        self.assertNotContains(pw_resp, 'name="password"')

        # 6. Dashboard stats match real DB records
        dash = self.client.get(reverse('scanner:dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertEqual(dash.context['total_url_scans'], 2)
        self.assertEqual(dash.context['total_email_scans'], 1)
        self.assertEqual(dash.context['safe_scans'], 1)
        self.assertEqual(dash.context['high_risk_scans'], 2)
        self.assertEqual(dash.context['total_threats'], 2)
        chart_data = json.loads(dash.context['chart_data_json'])
        self.assertEqual(chart_data['classification']['safe'], 1)
        self.assertEqual(chart_data['classification']['high_risk'], 2)

        # 7. History filters work
        hist_all = self.client.get(reverse('scanner:history'))
        self.assertEqual(hist_all.context['total_results'], 3)

        hist_email = self.client.get(reverse('scanner:history'), {'scan_type': 'email'})
        self.assertEqual(hist_email.context['total_results'], 1)

        hist_safe = self.client.get(reverse('scanner:history'), {'classification': 'Safe'})
        self.assertEqual(hist_safe.context['total_results'], 1)

        hist_search = self.client.get(reverse('scanner:history'), {'q': 'docs.python.org'})
        self.assertEqual(hist_search.context['total_results'], 1)

    def test_user_cannot_access_or_delete_other_users_records(self):
        url_scan = URLScanResult.objects.create(
            user=self.user_a,
            url='https://example.com',
            normalized_domain='example.com',
            classification='Safe',
            risk_score=10,
            detection_method='Test',
            indicators=[],
            explanation='Safe test',
            recommendations=[],
        )
        email_scan = EmailScanResult.objects.create(
            user=self.user_a,
            subject='Test',
            safe_preview='Test preview',
            content_snippet='Test content',
            extracted_urls=[],
            classification='Safe',
            risk_score=5,
            indicators=[],
            explanation='Safe test',
            recommendations=[],
        )

        self.client.force_login(self.user_b)

        # User B dashboard & history show 0 records
        dash_b = self.client.get(reverse('scanner:dashboard'))
        self.assertEqual(dash_b.context['total_url_scans'], 0)
        self.assertEqual(dash_b.context['total_email_scans'], 0)

        hist_b = self.client.get(reverse('scanner:history'))
        self.assertEqual(hist_b.context['total_results'], 0)

        # User B gets 404 on User A's detail and delete endpoints
        self.assertEqual(
            self.client.get(reverse('scanner:url_detail', args=[url_scan.id])).status_code, 404
        )
        self.assertEqual(
            self.client.get(reverse('scanner:email_detail', args=[email_scan.id])).status_code, 404
        )
        self.assertEqual(
            self.client.post(reverse('scanner:delete_url_scan', args=[url_scan.id])).status_code, 404
        )
        self.assertEqual(
            self.client.post(reverse('scanner:delete_email_scan', args=[email_scan.id])).status_code, 404
        )

        # Verify records still exist for User A
        self.assertTrue(URLScanResult.objects.filter(id=url_scan.id).exists())
        self.assertTrue(EmailScanResult.objects.filter(id=email_scan.id).exists())
