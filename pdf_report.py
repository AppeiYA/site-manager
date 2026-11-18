"""
pdf_report.py
-------------
Generates PDF reports matching the structure of `Downloads/july 23 weekly report.pdf`.
"""

import os
from html import escape
from datetime import datetime, timezone
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, KeepTogether

import config


def _ordinal_sup(n: int) -> str:
    """Returns ordinal string with HTML superscript for title line (e.g. 23<sup>rd</sup>)."""
    if 11 <= (n % 100) <= 13:
        suffix = 'th'
    else:
        suffix = {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')
    return f"{n}<sup>{suffix}</sup>"


def _ordinal_plain(n: int) -> str:
    """Returns plain ordinal string for dates (e.g. 12th, 7th)."""
    if 11 <= (n % 100) <= 13:
        suffix = 'th'
    else:
        suffix = {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')
    return f"{n}{suffix}"


def _fmt_ssl_date(dt: datetime | str | None) -> str:
    if dt is None:
        return "Unknown"
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return dt
    return dt.strftime("%d %B, %Y")




def _fmt_domain_date(dt: datetime | str | None) -> str:
    if dt is None:
        return "Unknown"
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return dt
    day_str = _ordinal_plain(dt.day)
    return f"{dt.strftime('%A')}, {day_str} of {dt.strftime('%B, %Y')}"



def _days_until(dt: datetime | str | None) -> int | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return None
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - now).days


def _format_category_name(category: str) -> str:
    labels = {
        "dns": "DNS",
        "http_security": "HTTP Security",
        "ssl_tls": "SSL/TLS",
    }
    return labels.get(category, category.replace("_", " ").title())


def _assessment_breakdown(assessment: dict) -> list[str]:
    """Create concise PDF-friendly lines from a stored assessment."""
    categories = assessment.get("categories") or {}
    lines = []
    for category, details in categories.items():
        if not isinstance(details, dict):
            continue
        status = str(details.get("status", "not_assessed")).replace("_", " ").upper()
        score = details.get("score")
        score_text = f"{score}/100" if score is not None else "N/A"
        lines.append(f"{_format_category_name(category)}: {status} ({score_text})")

    findings = assessment.get("findings") or []
    for finding in findings[:3]:
        if isinstance(finding, dict):
            severity = str(finding.get("severity", "info")).upper()
            description = escape(str(finding.get("description", "Assessment finding")))
            lines.append(f"Finding ({severity}): {description}")
    if len(findings) > 3:
        lines.append(f"...and {len(findings) - 3} more finding(s).")
    return lines



def generate_pdf_report(
    results: list,
    output_filename: str = "weekly_report.pdf",
    report_type: str = "Weekly",
    report_date: datetime | None = None
) -> str:
    """
    Generates a PDF report formatted matching the target sample PDF.

    `results` can be a list of result dicts or CheckResult SQLAlchemy objects.
    """
    if report_date is None:
        report_date = datetime.now(timezone.utc)

    doc = SimpleDocTemplate(
        output_filename,
        pagesize=letter,
        leftMargin=54,  # 0.75 in
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'ReportTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        alignment=1,  # Centered
        spaceAfter=25
    )

    heading_style = ParagraphStyle(
        'SiteHeading',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=11,
        leading=15,
        spaceAfter=4
    )

    bullet_style = ParagraphStyle(
        'SiteBullet',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        leftIndent=24,
        firstLineIndent=-12,
        spaceAfter=2
    )

    story = []

    # Title line matching sample PDF format:
    # "Weekly report on all the websites (23rd of July) 2026."
    day_ord = _ordinal_sup(report_date.day)
    month_name = report_date.strftime("%B")
    year_str = report_date.strftime("%Y")
    title_text = f"{report_type.capitalize()} report on all the websites ({day_ord} of {month_name}) {year_str}."

    story.append(Paragraph(f"<b>{title_text}</b>", title_style))

    for item in results:
        # Flexible attribute/dict reading
        if isinstance(item, dict):
            name = item.get('site_name') or item.get('name', 'Unknown')
            url = item.get('url', '')
            ssl_expiry = item.get('ssl_expiry')
            domain_expiry = item.get('domain_expiry')
            is_up = item.get('is_up', True)
            error_msg = item.get('error_message')
            override_threat = item.get('override_threat')
            is_bot_defender = item.get('is_bot_defender', False)
        else:
            name = getattr(item, 'site_name', 'Unknown')
            url = getattr(item, 'url', '')
            ssl_expiry = getattr(item, 'ssl_expiry', None)
            domain_expiry = getattr(item, 'domain_expiry', None)
            is_up = getattr(item, 'is_up', True)
            error_msg = getattr(item, 'error_message', None)
            override_threat = getattr(item, 'override_threat', None)
            is_bot_defender = getattr(item, 'is_bot_defender', False)

        site_block = []

        # Heading: Site Name (URL)
        head_html = f"<b>{name}</b> (<font color='#0066cc'><u>{url}</u></font>)"
        site_block.append(Paragraph(head_html, heading_style))

        # Bullet 1: SSL Expiry
        ssl_days = _days_until(ssl_expiry)
        ssl_text = _fmt_ssl_date(ssl_expiry)
        if ssl_days is not None and ssl_days <= config.EXPIRY_WARNING_DAYS:
            ssl_bullet = f"• &nbsp;The SSL expires on <font color='red'>{ssl_text}.</font>"
        else:
            ssl_bullet = f"• &nbsp;The SSL expires on {ssl_text}."
        site_block.append(Paragraph(ssl_bullet, bullet_style))

        # Bullet 2: Domain Expiry
        domain_days = _days_until(domain_expiry)
        domain_text = _fmt_domain_date(domain_expiry)
        if domain_days is not None and domain_days <= config.EXPIRY_WARNING_DAYS:
            dom_bullet = f"• &nbsp;The domain expires on <font color='red'>{domain_text}.</font>"
        else:
            dom_bullet = f"• &nbsp;The domain expires on {domain_text}."
        site_block.append(Paragraph(dom_bullet, bullet_style))

        # Bullet 3: Threat / Security status
        if override_threat:
            threat_text = override_threat
        elif not is_up:
            if is_bot_defender or (error_msg and ("403" in error_msg or "Cloudflare" in error_msg)):
                threat_text = "There are no security or vulnerability threats (Protected by Bot Defender)."
            else:
                threat_text = f"Site is unreachable: {error_msg or 'No response'}."
        else:
            threat_text = "There are no security or vulnerability threats."

        if not is_up and not override_threat and not is_bot_defender and not (error_msg and "403" in error_msg):
            threat_bullet = f"• &nbsp;<font color='red'>{threat_text}</font>"
        else:
            threat_bullet = f"• &nbsp;{threat_text}"

        site_block.append(Paragraph(threat_bullet, bullet_style))

        # Bullet 4: Health & Security Assessment Score
        try:
            import db
            assess = db.get_latest_assessment_for_site(name)
            if assess:
                o_score = assess["overall_score"]
                status = str(assess.get("overall_status", "unknown")).upper()
                findings_count = assess.get("total_findings", 0)
                if o_score is not None:
                    bullet_color = "#1e8449" if status == "HEALTHY" else ("#b9770e" if status == "WARNING" else "#c0392b")
                    assess_bullet = (
                        f"• &nbsp;Observability & Security Health: <font color='{bullet_color}'><b>{status} ({o_score}/100)</b></font> "
                        f"— {findings_count} finding{'s' if findings_count != 1 else ''} recorded."
                    )
                else:
                    assess_bullet = (
                        f"• &nbsp;Observability & Security Health: <b>{status}</b> "
                        f"— {findings_count} finding{'s' if findings_count != 1 else ''} recorded."
                    )
                site_block.append(Paragraph(assess_bullet, bullet_style))
                for detail in _assessment_breakdown(assess):
                    site_block.append(Paragraph(f"• &nbsp;{detail}", bullet_style))
        except Exception:
            pass

        site_block.append(Spacer(1, 14))

        story.append(KeepTogether(site_block))

    doc.build(story)
    return output_filename
