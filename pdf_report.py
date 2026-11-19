"""
pdf_report.py
-------------
Generates PDF reports matching the structure of `Downloads/july 23 weekly report.pdf`.

Layout:
- One monitored website per page (each site starts on a new page).
- Two newspaper-style columns per page.
- Complete assessment findings, including severity, component, evidence,
  remediation, and provider.
"""

import os
from html import escape
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    BaseDocTemplate,
    PageTemplate,
    Frame,
    Paragraph,
    Spacer,
    PageBreak,
    Table,
    TableStyle,
    HRFlowable,
)

import config


PAGE_WIDTH, PAGE_HEIGHT = letter
MARGIN = 54  # 0.75 in
COLUMN_GUTTER = 18
COLUMN_WIDTH = (PAGE_WIDTH - (2 * MARGIN) - COLUMN_GUTTER) / 2

STATUS_COLORS = {
    "healthy": "#1e8449",
    "warning": "#b9770e",
    "critical": "#c0392b",
    "failed": "#c0392b",
    "unknown": "#7f8c8d",
    "not_assessed": "#7f8c8d",
}

SEVERITY_COLORS = {
    "critical": "#8e1b1b",
    "high": "#c0392b",
    "medium": "#b9770e",
    "low": "#2874a6",
    "info": "#7f8c8d",
}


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


def _fmt_assessment_time(value) -> str:
    if not value:
        return "Unknown"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.strftime("%d %B %Y, %H:%M UTC")
    return str(value)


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
        "malware_reputation": "Threat / Malware",
    }
    return labels.get(category, str(category).replace("_", " ").title())


def _text(value) -> str:
    """Escape untrusted/dynamic text for ReportLab's paragraph markup."""
    return escape(str(value if value is not None else ""), quote=False)


def _multiline(value) -> str:
    """Escape text and preserve line breaks inside a paragraph."""
    return _text(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br/>")


def _latest_per_site(results: list) -> list:
    """Collapse a list of result dicts/objects to the most recent row per site."""
    latest = {}
    for item in results:
        if isinstance(item, dict):
            name = item.get("site_name") or item.get("name") or "Unknown"
            timestamp = item.get("timestamp")
        else:
            name = getattr(item, "site_name", None) or getattr(item, "name", "Unknown")
            timestamp = getattr(item, "timestamp", None)

        if timestamp is None:
            timestamp = datetime.min.replace(tzinfo=timezone.utc)
        elif isinstance(timestamp, str):
            try:
                timestamp = datetime.fromisoformat(timestamp)
            except ValueError:
                timestamp = datetime.min.replace(tzinfo=timezone.utc)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        previous = latest.get(name)
        if previous is None or timestamp >= previous[0]:
            latest[name] = (timestamp, item)

    return [
        item
        for _, (_, item) in sorted(latest.items(), key=lambda pair: pair[0].lower())
    ]


def _dedupe_findings(findings: list) -> list:
    """Drop exact duplicate findings that can arise from combined categories."""
    seen = set()
    unique = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        key = (
            finding.get("category"),
            finding.get("severity"),
            finding.get("description"),
            finding.get("affected_component"),
            finding.get("evidence"),
            finding.get("remediation"),
            finding.get("provider"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _severity_counts(findings: list) -> str:
    order = ("critical", "high", "medium", "low", "info")
    counts = {level: 0 for level in order}
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        counts[severity] = counts.get(severity, 0) + 1

    parts = [f"{counts[level]} {level}" for level in order if counts.get(level)]
    return " · ".join(parts) if parts else "none"


def _build_styles() -> dict:
    styles = getSampleStyleSheet()

    return {
        "site_heading": ParagraphStyle(
            "SiteHeading",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=17,
            textColor=colors.HexColor("#2c3e50"),
            spaceAfter=3,
        ),
        "site_url": ParagraphStyle(
            "SiteURL",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#2874a6"),
            spaceAfter=8,
        ),
        "summary": ParagraphStyle(
            "SiteSummary",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            spaceAfter=3,
        ),
        "section": ParagraphStyle(
            "SectionHeading",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13,
            textColor=colors.HexColor("#2c3e50"),
            spaceBefore=10,
            spaceAfter=5,
        ),
        "body": ParagraphStyle(
            "Body",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            spaceAfter=3,
        ),
        "muted": ParagraphStyle(
            "Muted",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=7.5,
            leading=10,
            textColor=colors.HexColor("#666666"),
            spaceAfter=4,
        ),
        "finding_title": ParagraphStyle(
            "FindingTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11.5,
            spaceBefore=7,
            spaceAfter=2,
        ),
        "finding_detail": ParagraphStyle(
            "FindingDetail",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=7.8,
            leading=10.5,
            leftIndent=8,
            spaceAfter=2,
        ),
    }


def _category_table(assessment: dict, styles: dict) -> Table | None:
    categories = assessment.get("categories") or {}
    if not isinstance(categories, dict) or not categories:
        return None

    rows = [["Category", "Status", "Score"]]
    for category, details in categories.items():
        if not isinstance(details, dict):
            continue
        status = str(details.get("status", "not_assessed")).replace("_", " ").upper()
        status_color = STATUS_COLORS.get(str(details.get("status", "unknown")).lower(), "#7f8c8d")
        score = details.get("score")
        score_text = f"{score}/100" if score is not None else "N/A"
        rows.append([
            Paragraph(f"<b>{_text(_format_category_name(category))}</b>", styles["finding_detail"]),
            Paragraph(f"<font color='{status_color}'><b>{_text(status)}</b></font>", styles["finding_detail"]),
            Paragraph(_text(score_text), styles["finding_detail"]),
        ])

    if len(rows) == 1:
        return None

    table = Table(
        rows,
        colWidths=[COLUMN_WIDTH * 0.44, COLUMN_WIDTH * 0.32, COLUMN_WIDTH * 0.24],
        repeatRows=1,
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d5d8dc")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    return table


def _assessment_flowables(assessment: dict, styles: dict) -> list:
    """Build the complete assessment section: scores, coverage, and all findings."""
    flowables = []
    findings = _dedupe_findings(assessment.get("findings") or [])
    overall_score = assessment.get("overall_score")
    overall_status = str(assessment.get("overall_status", "unknown"))
    status_color = STATUS_COLORS.get(overall_status.lower(), "#7f8c8d")
    score_text = f"{overall_score}/100" if overall_score is not None else "N/A"

    flowables.append(Paragraph("Assessment", styles["section"]))
    flowables.append(Paragraph(
        f"Overall health: <font color='{status_color}'><b>{_text(overall_status.replace('_', ' ').upper())}</b></font> "
        f"({_text(score_text)}) &nbsp;·&nbsp; "
        f"{len(findings)} finding{'s' if len(findings) != 1 else ''} "
        f"<font color='#666666'>({_text(_severity_counts(findings))})</font>",
        styles["body"],
    ))
    flowables.append(Paragraph(
        f"Latest assessment: {_text(_fmt_assessment_time(assessment.get('timestamp')))}",
        styles["muted"],
    ))

    category_table = _category_table(assessment, styles)
    if category_table is not None:
        flowables.append(category_table)

    # Surface category-level errors so a failed provider is not silently omitted.
    categories = assessment.get("categories") or {}
    error_lines = []
    for category, details in categories.items():
        if isinstance(details, dict) and details.get("error_message"):
            error_lines.append(
                f"<b>{_text(_format_category_name(category))}:</b> {_multiline(details['error_message'])}"
            )
    if error_lines:
        flowables.append(Spacer(1, 3))
        flowables.append(Paragraph("<br/>".join(error_lines), styles["muted"]))

    flowables.append(Paragraph(
        f"Findings ({len(findings)})",
        styles["section"],
    ))

    if not findings:
        flowables.append(Paragraph(
            "No findings were recorded for this assessment.",
            styles["body"],
        ))
        return flowables

    for index, finding in enumerate(findings, start=1):
        severity = str(finding.get("severity", "info")).lower()
        severity_color = SEVERITY_COLORS.get(severity, "#7f8c8d")
        category = _format_category_name(finding.get("category", "general"))
        description = finding.get("description") or "Assessment finding"
        affected_component = finding.get("affected_component")
        evidence = finding.get("evidence")
        remediation = finding.get("remediation")
        provider = finding.get("provider")

        flowables.append(Paragraph(
            f"{index}. <font color='{severity_color}'><b>{_text(severity.upper())}</b></font> "
            f"· <b>{_text(category)}</b>",
            styles["finding_title"],
        ))
        flowables.append(Paragraph(_multiline(description), styles["finding_detail"]))

        if affected_component:
            flowables.append(Paragraph(
                f"<b>Component:</b> {_multiline(affected_component)}",
                styles["finding_detail"],
            ))
        if evidence:
            flowables.append(Paragraph(
                f"<b>Evidence:</b> {_multiline(evidence)}",
                styles["finding_detail"],
            ))
        if remediation:
            flowables.append(Paragraph(
                f"<b>Remediation:</b> {_multiline(remediation)}",
                styles["finding_detail"],
            ))
        if provider:
            flowables.append(Paragraph(
                f"<font color='#666666'><b>Provider:</b> {_text(provider)}</font>",
                styles["finding_detail"],
            ))

        flowables.append(HRFlowable(
            width="100%",
            thickness=0.35,
            color=colors.HexColor("#e5e8e8"),
            spaceBefore=4,
            spaceAfter=2,
        ))

    return flowables


def _site_value(item, key, default=None):
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def generate_pdf_report(
    results: list,
    output_filename: str = "weekly_report.pdf",
    report_type: str = "Weekly",
    report_date: datetime | None = None
) -> str:
    """
    Generates a PDF report with one website per page and a two-column layout.

    `results` can be a list of result dicts or CheckResult SQLAlchemy objects.
    Every assessment finding for the site is included in full.
    """
    if report_date is None:
        report_date = datetime.now(timezone.utc)

    styles = _build_styles()

    doc = BaseDocTemplate(
        output_filename,
        pagesize=letter,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN,
        bottomMargin=MARGIN,
        title=f"{report_type.capitalize()} Website Monitoring Report",
        author="Site Monitor Control Center",
    )

    frame_height = PAGE_HEIGHT - (2 * MARGIN)
    left_frame = Frame(
        MARGIN,
        MARGIN,
        COLUMN_WIDTH,
        frame_height,
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
        id="left_column",
    )
    right_frame = Frame(
        MARGIN + COLUMN_WIDTH + COLUMN_GUTTER,
        MARGIN,
        COLUMN_WIDTH,
        frame_height,
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
        id="right_column",
    )

    day_ord = _ordinal_sup(report_date.day)
    month_name = report_date.strftime("%B")
    year_str = report_date.strftime("%Y")
    title_text = f"{report_type.capitalize()} report on all the websites ({day_ord} of {month_name}) {year_str}."
    header_title = (
        f"{report_type.capitalize()} report on all the websites "
        f"({_ordinal_plain(report_date.day)} of {month_name}) {year_str}."
    )

    def _decorate_page(canvas, doc_obj):
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(colors.HexColor("#2c3e50"))
        canvas.drawString(MARGIN, PAGE_HEIGHT - 34, header_title)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawRightString(PAGE_WIDTH - MARGIN, PAGE_HEIGHT - 34, f"Page {doc_obj.page}")
        canvas.setStrokeColor(colors.HexColor("#d5d8dc"))
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN, PAGE_HEIGHT - 40, PAGE_WIDTH - MARGIN, PAGE_HEIGHT - 40)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(MARGIN, 30, "Generated by Site Monitor Control Center")
        canvas.drawRightString(PAGE_WIDTH - MARGIN, 30, report_date.strftime("%d %b %Y"))
        canvas.restoreState()

    doc.addPageTemplates([
        PageTemplate(
            id="two_column",
            frames=[left_frame, right_frame],
            onPage=_decorate_page,
        )
    ])

    story = []
    sites = _latest_per_site(results)

    if not sites:
        story.append(Paragraph(f"<b>{title_text}</b>", styles["site_heading"]))
        story.append(Spacer(1, 10))
        story.append(Paragraph("No website results were available for this report.", styles["body"]))
        doc.build(story)
        return output_filename

    for index, item in enumerate(sites):
        if index:
            story.append(PageBreak())

        name = _site_value(item, "site_name") or _site_value(item, "name", "Unknown")
        url = _site_value(item, "url", "") or ""
        ssl_expiry = _site_value(item, "ssl_expiry")
        domain_expiry = _site_value(item, "domain_expiry")
        is_up = _site_value(item, "is_up", True)
        error_msg = _site_value(item, "error_message")
        override_threat = _site_value(item, "override_threat")
        is_bot_defender = _site_value(item, "is_bot_defender", False)

        # Site heading and URL
        story.append(Paragraph(_text(name), styles["site_heading"]))
        if url:
            story.append(Paragraph(_text(url), styles["site_url"]))

        # Operational summary
        if override_threat:
            status_text = f"<font color='#1e8449'><b>Operational</b></font> (overridden: {_text(override_threat)})"
        elif not is_up:
            if is_bot_defender or (error_msg and ("403" in str(error_msg) or "Cloudflare" in str(error_msg))):
                status_text = (
                    "<font color='#b9770e'><b>Bot Defender Blocked</b></font> "
                    f"({_text(error_msg or 'HTTP 403')})"
                )
            else:
                status_text = f"<font color='#c0392b'><b>DOWN</b></font> — {_text(error_msg or 'No response')}"
        else:
            status_text = "<font color='#1e8449'><b>Up</b></font>"
        story.append(Paragraph(status_text, styles["summary"]))

        # SSL and domain expiry
        ssl_days = _days_until(ssl_expiry)
        ssl_text = _fmt_ssl_date(ssl_expiry)
        if ssl_days is not None and ssl_days <= config.EXPIRY_WARNING_DAYS:
            story.append(Paragraph(
                f"SSL expires on <font color='red'><b>{_text(ssl_text)}</b></font> "
                f"({ssl_days} day{'s' if ssl_days != 1 else ''} left).",
                styles["summary"],
            ))
        else:
            story.append(Paragraph(f"SSL expires on {_text(ssl_text)}.", styles["summary"]))

        domain_days = _days_until(domain_expiry)
        domain_text = _fmt_domain_date(domain_expiry)
        if domain_days is not None and domain_days <= config.EXPIRY_WARNING_DAYS:
            story.append(Paragraph(
                f"Domain expires on <font color='red'><b>{_text(domain_text)}</b></font> "
                f"({domain_days} day{'s' if domain_days != 1 else ''} left).",
                styles["summary"],
            ))
        else:
            story.append(Paragraph(f"Domain expires on {_text(domain_text)}.", styles["summary"]))

        # Complete assessment and findings
        try:
            import db
            assessment = db.get_latest_assessment_for_site(name)
        except Exception:
            assessment = None

        if assessment:
            story.extend(_assessment_flowables(assessment, styles))
        else:
            story.append(Paragraph("Assessment", styles["section"]))
            story.append(Paragraph(
                "No assessment data has been recorded for this website yet.",
                styles["body"],
            ))

        story.append(Spacer(1, 12))

    doc.build(story)
    return output_filename
