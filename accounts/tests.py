import re

from django.contrib.auth.models import User
from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode


class AuthenticationTests(TestCase):
    def test_protected_routes_redirect_when_logged_out(self):
        protected_names = [
            'scanner:dashboard',
            'scanner:url_scanner',
            'scanner:email_analyzer',
            'scanner:password_checker',
            'scanner:history',
        ]
        for name in protected_names:
            resp = self.client.get(reverse(name))
            self.assertEqual(resp.status_code, 302)
            self.assertIn(reverse('accounts:login'), resp.url)

    def test_register_login_and_logout_flow(self):
        resp = self.client.post(
            reverse('accounts:register'),
            {
                'username': 'analyst1',
                'email': 'analyst1@example.com',
                'password1': 'StrongPass#2026!',
                'password2': 'StrongPass#2026!',
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse('scanner:dashboard'))
        self.assertTrue(User.objects.filter(username='analyst1').exists())

        # GET logout should not be permitted
        get_logout = self.client.get(reverse('accounts:logout'))
        self.assertEqual(get_logout.status_code, 405)

        # POST logout succeeds
        post_logout = self.client.post(reverse('accounts:logout'))
        self.assertEqual(post_logout.status_code, 302)
        self.assertEqual(post_logout.url, reverse('accounts:login'))

        # Login with created credentials
        login_resp = self.client.post(
            reverse('accounts:login'),
            {'username': 'analyst1', 'password': 'StrongPass#2026!'},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp.url, reverse('scanner:dashboard'))

    def test_duplicate_email_rejected(self):
        User.objects.create_user(username='first', email='dup@example.com', password='StrongPass#2026!')
        resp = self.client.post(
            reverse('accounts:register'),
            {
                'username': 'second',
                'email': 'DUP@example.com',
                'password1': 'StrongPass#2026!',
                'password2': 'StrongPass#2026!',
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(User.objects.filter(username='second').exists())


class PasswordResetTests(TestCase):
    def setUp(self):
        self.old_password = 'OldStrongPass#2026!'
        self.new_password = 'NewStrongPass#2027!'
        self.user = User.objects.create_user(
            username='resetuser',
            email='resetuser@example.com',
            password=self.old_password,
        )

    def test_login_page_contains_forgot_password_link(self):
        resp = self.client.get(reverse('accounts:login'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Forgot Password?')
        self.assertContains(resp, reverse('accounts:password_reset'))

    def test_forgot_password_page_renders_responsively(self):
        resp = self.client.get(reverse('accounts:password_reset'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Forgot Your Password?')
        self.assertContains(resp, 'Send Reset Link')
        self.assertContains(resp, reverse('accounts:login'))
        self.assertContains(resp, 'name="viewport"')
        self.assertContains(resp, 'auth-wrapper')

    def test_password_reset_does_not_reveal_unregistered_email(self):
        resp_known = self.client.post(
            reverse('accounts:password_reset'),
            {'email': self.user.email},
            follow=True,
        )
        self.assertEqual(resp_known.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)

        mail.outbox.clear()
        resp_unknown = self.client.post(
            reverse('accounts:password_reset'),
            {'email': 'notregistered@example.com'},
            follow=True,
        )
        self.assertEqual(resp_unknown.status_code, 200)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(resp_known.content, resp_unknown.content)

    def test_full_password_reset_flow_and_token_invalidation(self):
        # 1. Submit registered email
        reset_resp = self.client.post(
            reverse('accounts:password_reset'),
            {'email': self.user.email},
        )
        self.assertRedirects(reset_resp, reverse('accounts:password_reset_done'))
        self.assertEqual(len(mail.outbox), 1)

        email_msg = mail.outbox[0]
        self.assertIn('[Cyber Shield AI] Password Reset Request', email_msg.subject)
        self.assertNotIn(self.old_password, email_msg.body)

        # 2. Extract reset link from generated email
        match = re.search(r'https?://[^/\s]+(/accounts/reset/[^\s]+)', email_msg.body)
        self.assertIsNotNone(match, f'Reset URL not found in email body: {email_msg.body}')
        reset_path = match.group(1)

        # 3. Open reset link (follows redirect to set-password session token)
        confirm_get = self.client.get(reset_path, follow=True)
        self.assertEqual(confirm_get.status_code, 200)
        self.assertContains(confirm_get, 'Set a New Password')
        self.assertContains(confirm_get, 'toggle-pw-btn')
        set_pw_url = confirm_get.request['PATH_INFO']

        # 4. Mismatched / weak password fails validation
        bad_post = self.client.post(
            set_pw_url,
            {'new_password1': 'short', 'new_password2': 'mismatch'},
        )
        self.assertEqual(bad_post.status_code, 200)
        self.assertTrue(bad_post.context['form'].errors)

        # 5. Valid new password succeeds and redirects to complete page
        good_post = self.client.post(
            set_pw_url,
            {'new_password1': self.new_password, 'new_password2': self.new_password},
            follow=True,
        )
        self.assertRedirects(good_post, reverse('accounts:password_reset_complete'))
        self.assertContains(good_post, 'Password Reset Successful')
        self.assertContains(good_post, reverse('accounts:login'))

        # 6. Login with old password fails
        old_login = self.client.post(
            reverse('accounts:login'),
            {'username': self.user.username, 'password': self.old_password},
        )
        self.assertEqual(old_login.status_code, 200)
        self.assertFalse(old_login.wsgi_request.user.is_authenticated)

        # 7. Login with new password succeeds
        new_login = self.client.post(
            reverse('accounts:login'),
            {'username': self.user.username, 'password': self.new_password},
        )
        self.assertRedirects(new_login, reverse('scanner:dashboard'))

        # 8. Reusing the already-used reset link fails
        reuse_resp = self.client.get(reset_path, follow=True)
        self.assertEqual(reuse_resp.status_code, 200)
        self.assertFalse(reuse_resp.context['validlink'])
        self.assertContains(reuse_resp, 'Reset Link Invalid or Expired')

    def test_invalid_reset_token_rejected(self):
        uid = urlsafe_base64_encode(force_bytes(self.user.pk))
        bad_url = reverse('accounts:password_reset_confirm', args=[uid, 'invalid-token-123'])
        resp = self.client.get(bad_url, follow=True)
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.context['validlink'])
        self.assertContains(resp, 'Reset Link Invalid or Expired')

    @override_settings(PASSWORD_RESET_TIMEOUT=-1)
    def test_expired_reset_token_rejected(self):
        uid = urlsafe_base64_encode(force_bytes(self.user.pk))
        token = default_token_generator.make_token(self.user)
        expired_url = reverse('accounts:password_reset_confirm', args=[uid, token])
        resp = self.client.get(expired_url, follow=True)
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.context['validlink'])
        self.assertContains(resp, 'Reset Link Invalid or Expired')
