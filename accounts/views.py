from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.views import (
    LoginView,
    LogoutView,
    PasswordResetCompleteView,
    PasswordResetConfirmView,
    PasswordResetDoneView,
    PasswordResetView,
)
from django.shortcuts import redirect, render
from django.urls import reverse_lazy

from .forms import (
    CyberAuthenticationForm,
    CyberPasswordResetForm,
    CyberSetPasswordForm,
    RegisterForm,
)


class CyberLoginView(LoginView):
    template_name = 'accounts/login.html'
    authentication_form = CyberAuthenticationForm
    redirect_authenticated_user = True


class CyberLogoutView(LogoutView):
    http_method_names = ['post', 'options']


class CyberPasswordResetView(PasswordResetView):
    template_name = 'accounts/password_reset_form.html'
    form_class = CyberPasswordResetForm
    email_template_name = 'accounts/password_reset_email.txt'
    subject_template_name = 'accounts/password_reset_subject.txt'
    success_url = reverse_lazy('accounts:password_reset_done')


class CyberPasswordResetDoneView(PasswordResetDoneView):
    template_name = 'accounts/password_reset_done.html'


class CyberPasswordResetConfirmView(PasswordResetConfirmView):
    template_name = 'accounts/password_reset_confirm.html'
    form_class = CyberSetPasswordForm
    success_url = reverse_lazy('accounts:password_reset_complete')


class CyberPasswordResetCompleteView(PasswordResetCompleteView):
    template_name = 'accounts/password_reset_complete.html'


def register_view(request):
    if request.user.is_authenticated:
        return redirect('scanner:dashboard')

    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, 'Account created. Welcome to Cyber Shield AI.')
            return redirect('scanner:dashboard')
    else:
        form = RegisterForm()

    return render(request, 'accounts/register.html', {'form': form})
