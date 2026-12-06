from django import forms

from .services.url_analyzer import URLValidationError, validate_and_normalize_url


class URLScanForm(forms.Form):
    url = forms.CharField(
        max_length=2048,
        label='Target URL',
        widget=forms.TextInput(
            attrs={
                'class': 'form-control cyber-input',
                'placeholder': 'https://example.com/login',
                'autocomplete': 'off',
                'spellcheck': 'false',
            }
        ),
    )

    def clean_url(self):
        raw_url = self.cleaned_data.get('url', '')
        try:
            validate_and_normalize_url(raw_url)
        except URLValidationError as exc:
            raise forms.ValidationError(str(exc)) from exc
        return raw_url.strip()


class EmailScanForm(forms.Form):
    subject = forms.CharField(
        required=False,
        max_length=255,
        label='Email Subject (Optional)',
        widget=forms.TextInput(
            attrs={
                'class': 'form-control cyber-input',
                'placeholder': 'e.g. Urgent: Verify your account within 24 hours',
                'autocomplete': 'off',
            }
        ),
    )
    content = forms.CharField(
        max_length=15000,
        label='Email or Message Content',
        widget=forms.Textarea(
            attrs={
                'class': 'form-control cyber-input',
                'rows': 8,
                'placeholder': 'Paste suspicious email body or message text here for static analysis...',
            }
        ),
    )

    def clean_content(self):
        content = (self.cleaned_data.get('content') or '').strip()
        if len(content) < 10:
            raise forms.ValidationError('Please paste at least 10 characters of message content to analyze.')
        return content
