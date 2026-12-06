from django.contrib import admin

from .models import EmailScanResult, URLScanResult


@admin.register(URLScanResult)
class URLScanResultAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'classification', 'risk_score', 'detection_method', 'created_at')
    list_filter = ('classification', 'created_at')
    search_fields = ('url', 'normalized_domain', 'user__username')
    readonly_fields = ('created_at',)


@admin.register(EmailScanResult)
class EmailScanResultAdmin(admin.ModelAdmin):
    list_display = ('id', 'user', 'classification', 'risk_score', 'safe_preview', 'created_at')
    list_filter = ('classification', 'created_at')
    search_fields = ('subject', 'safe_preview', 'user__username')
    readonly_fields = ('created_at',)
