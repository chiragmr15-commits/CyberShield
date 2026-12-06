import json
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.db.models.functions import TruncDate
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .forms import EmailScanForm, URLScanForm
from .models import EmailScanResult, URLScanResult
from .services.email_analyzer import analyze_email
from .services.url_analyzer import analyze_url, get_model_metrics


@login_required
def dashboard_view(request):
    user = request.user
    url_qs = URLScanResult.objects.filter(user=user)
    email_qs = EmailScanResult.objects.filter(user=user)

    total_url_scans = url_qs.count()
    total_email_scans = email_qs.count()

    url_counts = url_qs.aggregate(
        safe=Count('id', filter=Q(classification='Safe')),
        suspicious=Count('id', filter=Q(classification='Suspicious')),
        high_risk=Count('id', filter=Q(classification='High Risk')),
    )
    email_counts = email_qs.aggregate(
        safe=Count('id', filter=Q(classification='Safe')),
        suspicious=Count('id', filter=Q(classification='Suspicious')),
        high_risk=Count('id', filter=Q(classification='High Risk')),
    )

    safe_scans = (url_counts['safe'] or 0) + (email_counts['safe'] or 0)
    suspicious_scans = (url_counts['suspicious'] or 0) + (email_counts['suspicious'] or 0)
    high_risk_scans = (url_counts['high_risk'] or 0) + (email_counts['high_risk'] or 0)
    total_threats = suspicious_scans + high_risk_scans

    # Recent scanning activity over the last 7 days (real DB records)
    today = timezone.localdate()
    start_date = today - timedelta(days=6)
    days = [start_date + timedelta(days=offset) for offset in range(7)]

    url_daily = dict(
        url_qs.filter(created_at__date__gte=start_date)
        .annotate(day=TruncDate('created_at'))
        .values('day')
        .annotate(c=Count('id'))
        .values_list('day', 'c')
    )
    email_daily = dict(
        email_qs.filter(created_at__date__gte=start_date)
        .annotate(day=TruncDate('created_at'))
        .values('day')
        .annotate(c=Count('id'))
        .values_list('day', 'c')
    )

    activity_labels = [d.strftime('%b %d') for d in days]
    activity_url_counts = [int(url_daily.get(d, 0)) for d in days]
    activity_email_counts = [int(email_daily.get(d, 0)) for d in days]

    # Combine recent records from both tables, sorted newest first
    recent_urls = [
        {
            'id': item.id,
            'scan_type': 'URL',
            'target': item.url.replace('http://', 'hxxp://').replace('https://', 'hxxps://'),
            'classification': item.classification,
            'risk_score': item.risk_score,
            'created_at': item.created_at,
            'detail_url_name': 'scanner:url_detail',
        }
        for item in url_qs[:8]
    ]
    recent_emails = [
        {
            'id': item.id,
            'scan_type': 'Email',
            'target': item.safe_preview,
            'classification': item.classification,
            'risk_score': item.risk_score,
            'created_at': item.created_at,
            'detail_url_name': 'scanner:email_detail',
        }
        for item in email_qs[:8]
    ]
    recent_records = sorted(
        recent_urls + recent_emails,
        key=lambda r: r['created_at'],
        reverse=True,
    )[:8]

    chart_data = {
        'classification': {
            'safe': safe_scans,
            'suspicious': suspicious_scans,
            'high_risk': high_risk_scans,
        },
        'activity': {
            'labels': activity_labels,
            'url_scans': activity_url_counts,
            'email_scans': activity_email_counts,
        },
    }

    context = {
        'total_url_scans': total_url_scans,
        'total_email_scans': total_email_scans,
        'total_threats': total_threats,
        'safe_scans': safe_scans,
        'suspicious_scans': suspicious_scans,
        'high_risk_scans': high_risk_scans,
        'recent_records': recent_records,
        'chart_data_json': json.dumps(chart_data),
        'model_metrics': get_model_metrics(),
    }
    return render(request, 'scanner/dashboard.html', context)


@login_required
def url_scanner_view(request):
    scan_result = None
    saved_record = None

    if request.method == 'POST':
        form = URLScanForm(request.POST)
        if form.is_valid():
            analysis = analyze_url(form.cleaned_data['url'])
            saved_record = URLScanResult.objects.create(
                user=request.user,
                url=analysis['url'],
                normalized_domain=analysis['normalized_domain'],
                classification=analysis['classification'],
                risk_score=analysis['risk_score'],
                detection_method=analysis['detection_method'],
                ml_probability=analysis['ml_probability'],
                indicators=analysis['indicators'],
                explanation=analysis['explanation'],
                recommendations=analysis['recommendations'],
            )
            scan_result = analysis
            scan_result['defanged_url'] = (
                analysis['url'].replace('http://', 'hxxp://').replace('https://', 'hxxps://')
            )
    else:
        form = URLScanForm()

    return render(
        request,
        'scanner/url_scanner.html',
        {
            'form': form,
            'result': scan_result,
            'saved_record': saved_record,
            'model_metrics': get_model_metrics(),
        },
    )


@login_required
def email_analyzer_view(request):
    scan_result = None
    saved_record = None

    if request.method == 'POST':
        form = EmailScanForm(request.POST)
        if form.is_valid():
            analysis = analyze_email(
                content=form.cleaned_data['content'],
                subject=form.cleaned_data.get('subject', ''),
            )
            saved_record = EmailScanResult.objects.create(
                user=request.user,
                subject=analysis['subject'],
                safe_preview=analysis['safe_preview'],
                content_snippet=analysis['content_snippet'],
                extracted_urls=analysis['extracted_urls'],
                classification=analysis['classification'],
                risk_score=analysis['risk_score'],
                indicators=analysis['indicators'],
                explanation=analysis['explanation'],
                recommendations=analysis['recommendations'],
            )
            scan_result = analysis
    else:
        form = EmailScanForm()

    return render(
        request,
        'scanner/email_analyzer.html',
        {
            'form': form,
            'result': scan_result,
            'saved_record': saved_record,
        },
    )


@login_required
def password_checker_view(request):
    # Password checking runs strictly locally in the user's browser;
    # passwords are never transmitted, logged, or saved in the database.
    return render(request, 'scanner/password_checker.html')


@login_required
def history_view(request):
    user = request.user
    query = request.GET.get('q', '').strip()
    scan_type = request.GET.get('scan_type', 'all').strip().lower()
    classification = request.GET.get('classification', 'all').strip()

    records = []

    if scan_type in ('all', 'url'):
        url_qs = URLScanResult.objects.filter(user=user)
        if query:
            url_qs = url_qs.filter(
                Q(url__icontains=query) | Q(normalized_domain__icontains=query)
            )
        if classification in ('Safe', 'Suspicious', 'High Risk'):
            url_qs = url_qs.filter(classification=classification)

        for item in url_qs:
            records.append(
                {
                    'id': item.id,
                    'scan_type': 'URL',
                    'target_display': item.url.replace('http://', 'hxxp://').replace('https://', 'hxxps://'),
                    'classification': item.classification,
                    'risk_score': item.risk_score,
                    'created_at': item.created_at,
                    'detail_url_name': 'scanner:url_detail',
                }
            )

    if scan_type in ('all', 'email'):
        email_qs = EmailScanResult.objects.filter(user=user)
        if query:
            email_qs = email_qs.filter(
                Q(safe_preview__icontains=query)
                | Q(subject__icontains=query)
                | Q(content_snippet__icontains=query)
            )
        if classification in ('Safe', 'Suspicious', 'High Risk'):
            email_qs = email_qs.filter(classification=classification)

        for item in email_qs:
            records.append(
                {
                    'id': item.id,
                    'scan_type': 'Email',
                    'target_display': item.safe_preview,
                    'classification': item.classification,
                    'risk_score': item.risk_score,
                    'created_at': item.created_at,
                    'detail_url_name': 'scanner:email_detail',
                }
            )

    records.sort(key=lambda r: r['created_at'], reverse=True)

    paginator = Paginator(records, 12)
    page_obj = paginator.get_page(request.GET.get('page'))

    return render(
        request,
        'scanner/history.html',
        {
            'page_obj': page_obj,
            'total_results': len(records),
            'query': query,
            'scan_type': scan_type,
            'classification': classification,
        },
    )


@login_required
def url_detail_view(request, pk):
    scan = get_object_or_404(URLScanResult, pk=pk, user=request.user)
    defanged_url = scan.url.replace('http://', 'hxxp://').replace('https://', 'hxxps://')
    return render(
        request,
        'scanner/url_detail.html',
        {'scan': scan, 'defanged_url': defanged_url},
    )


@login_required
def email_detail_view(request, pk):
    scan = get_object_or_404(EmailScanResult, pk=pk, user=request.user)
    return render(request, 'scanner/email_detail.html', {'scan': scan})


@login_required
@require_POST
def delete_url_scan_view(request, pk):
    scan = get_object_or_404(URLScanResult, pk=pk, user=request.user)
    scan.delete()
    messages.success(request, 'URL scan record deleted from your history.')
    return redirect('scanner:history')


@login_required
@require_POST
def delete_email_scan_view(request, pk):
    scan = get_object_or_404(EmailScanResult, pk=pk, user=request.user)
    scan.delete()
    messages.success(request, 'Email analysis record deleted from your history.')
    return redirect('scanner:history')
