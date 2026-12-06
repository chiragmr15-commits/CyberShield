from django import forms
from django.contrib.auth.forms import (
    AuthenticationForm,
    PasswordResetForm,
    SetPasswordForm,
    UserCreationForm,
)
from django.contrib.auth.models import User


class RegisterForm(UserCreationForm):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(
            attrs={
                'class': 'form-control cyber-input',
                'placeholder': 'analyst@organization.com',
                'autocomplete': 'email',
            }
        ),
    )

    class Meta:
        model = User
        fields = ('username', 'email')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Choose a username',
                'autocomplete': 'username',
            }
        )
        self.fields['password1'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Create a strong password',
                'autocomplete': 'new-password',
            }
        )
        self.fields['password2'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Confirm your password',
                'autocomplete': 'new-password',
            }
        )

    def clean_email(self):
        email = self.cleaned_data.get('email', '').strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError('An account with this email already exists.')
        return email


class CyberAuthenticationForm(AuthenticationForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Enter your username',
                'autocomplete': 'username',
            }
        )
        self.fields['password'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Enter your password',
                'autocomplete': 'current-password',
            }
        )


class CyberPasswordResetForm(PasswordResetForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['email'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'analyst@organization.com',
                'autocomplete': 'email',
            }
        )


class CyberSetPasswordForm(SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['new_password1'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Enter a strong new password',
                'autocomplete': 'new-password',
            }
        )
        self.fields['new_password2'].widget.attrs.update(
            {
                'class': 'form-control cyber-input',
                'placeholder': 'Confirm your new password',
                'autocomplete': 'new-password',
            }
        )
