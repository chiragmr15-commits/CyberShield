from django.urls import path

from .views import (
    CyberLoginView,
    CyberLogoutView,
    CyberPasswordResetCompleteView,
    CyberPasswordResetConfirmView,
    CyberPasswordResetDoneView,
    CyberPasswordResetView,
    register_view,
)

app_name = 'accounts'

urlpatterns = [
    path('login/', CyberLoginView.as_view(), name='login'),
    path('register/', register_view, name='register'),
    path('logout/', CyberLogoutView.as_view(), name='logout'),
    path('password-reset/', CyberPasswordResetView.as_view(), name='password_reset'),
    path('password-reset/done/', CyberPasswordResetDoneView.as_view(), name='password_reset_done'),
    path(
        'reset/<uidb64>/<token>/',
        CyberPasswordResetConfirmView.as_view(),
        name='password_reset_confirm',
    ),
    path(
        'reset/done/',
        CyberPasswordResetCompleteView.as_view(),
        name='password_reset_complete',
    ),
]
