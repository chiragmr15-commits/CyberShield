from django.urls import path

from . import views

app_name = 'scanner'

urlpatterns = [
    path('', views.dashboard_view, name='dashboard'),
    path('url-scanner/', views.url_scanner_view, name='url_scanner'),
    path('email-analyzer/', views.email_analyzer_view, name='email_analyzer'),
    path('password-checker/', views.password_checker_view, name='password_checker'),
    path('history/', views.history_view, name='history'),
    path('history/url/<int:pk>/', views.url_detail_view, name='url_detail'),
    path('history/email/<int:pk>/', views.email_detail_view, name='email_detail'),
    path('history/url/<int:pk>/delete/', views.delete_url_scan_view, name='delete_url_scan'),
    path('history/email/<int:pk>/delete/', views.delete_email_scan_view, name='delete_email_scan'),
]
