from django.conf import settings
from django.db import models

CLASSIFICATION_CHOICES = [
    ('Safe', 'Safe'),
    ('Suspicious', 'Suspicious'),
    ('High Risk', 'High Risk'),
]


class URLScanResult(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='url_scans',
    )
    url = models.CharField(max_length=2048)
    normalized_domain = models.CharField(max_length=255, blank=True)
    classification = models.CharField(max_length=20, choices=CLASSIFICATION_CHOICES)
    risk_score = models.PositiveSmallIntegerField()
    detection_method = models.CharField(max_length=120)
    ml_probability = models.FloatField(null=True, blank=True)
    indicators = models.JSONField(default=list)
    explanation = models.TextField()
    recommendations = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['user', 'classification']),
        ]

    def __str__(self):
        return f'{self.user.username} | {self.classification} ({self.risk_score}) | {self.url[:60]}'


class EmailScanResult(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='email_scans',
    )
    subject = models.CharField(max_length=255, blank=True)
    safe_preview = models.CharField(max_length=220)
    content_snippet = models.TextField()
    extracted_urls = models.JSONField(default=list)
    classification = models.CharField(max_length=20, choices=CLASSIFICATION_CHOICES)
    risk_score = models.PositiveSmallIntegerField()
    indicators = models.JSONField(default=list)
    explanation = models.TextField()
    recommendations = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['user', 'classification']),
        ]

    def __str__(self):
        return f'{self.user.username} | {self.classification} ({self.risk_score}) | {self.safe_preview[:50]}'
