"""
report.py
---------
Builds the HTML bodies for the daily and weekly emails.

Daily report  -> issues found *today*, plus any hosting/domain
                 subscription expiring within the next
                 config.EXPIRY_WARNING_DAYS days (shown in red).
Weekly report -> overall status of every site for the past 7 days.
"""

from collections import defaultdict
from datetime import datetime, timezone
from html import escape

import config

RED = "color:#c0392b;font-weight:bold;"
GREEN = "color:#1e8449;font-weight:bold;"
ORANGE = "color:#b9770e;font-weight:bold;"

STYLE = """
<style>
  body { font-family: Arial, Helvetica, sans-serif; color:#222; margin: 20px; }
  table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
  th, td { border: 1px solid #ddd; padding: 10px; text-align: left; font-size: 13px; }
  th { background-color: #2c3e50; color: #fff; }
  tr:nth-child(even) { background-color: #f7f7f7; }
  h2 { color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom: 4px; margin-top: 25px; }
  .ok { color:#1e8449; font-weight:bold; }
  .bad { color:#c0392b; font-weight:bold; }
  .bot { color:#b9770e; font-weight:bold; }
</style>
"""


def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _fmt_date(dt):
    if dt is None:
        return "Unknown"
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return escape(dt)
    return escape(dt.strftime("%A, %d %B %Y"))


def _days_until(dt):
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


def _expiry_cell(dt):
    """Return an HTML snippet for an expiry date, in red if within the warning window."""
    if dt is None:
        return "<span class='bad'>Could not verify</span>"
    days = _days_until(dt)
    text = _fmt_date(dt)
    if days is not None and days <= config.EXPIRY_WARNING_DAYS:
        return f"<span style='{RED}'>{text} ({days} day{'s' if days != 1 else ''} left)</span>"
    return text


def _format_category_name(category):
    labels = {
        "dns": "DNS",
        "http_security": "HTTP Security",
        "ssl_tls": "SSL/TLS",
    }
    return labels.get(category, category.replace("_", " ").title())


def _assessment_details_html(assessment):
    """Format a compact category and finding summary for email reports."""
    if not assessment:
        return "No assessment data"

    categories = assessment.get("categories") or {}
    category_parts = []
    for category, details in categories.items():
        if not isinstance(details, dict):
            continue
        status = str(details.get("status", "not_assessed")).replace("_", " ").upper()
        score = details.get("score")
        score_text = f"{score}/100" if score is not None else "N/A"
        category_parts.append(
            f"{escape(_format_category_name(category))}: "
            f"{escape(status)} ({escape(str(score_text))})"
        )

    findings = assessment.get("findings") or []
    finding_parts = []
    for finding in findings[:2]:
        if isinstance(finding, dict):
            severity = escape(str(finding.get("severity", "info")).upper())
            description = escape(str(finding.get("description", "Assessment finding")))
            finding_parts.append(f"{severity}: {description}")
    if len(findings) > 2:
        finding_parts.append(f"...and {len(findings) - 2} more")

    details = "<br>".join(category_parts) if category_parts else "No category details"
    if finding_parts:
        details += "<br><b>Findings:</b> " + "<br>".join(finding_parts)
    return details


def _latest_per_site(results):
    """Collapse a list of CheckResult or dict rows to the most recent one per site."""
    latest = {}
    for r in results:
        name = _get(r, "site_name", "Unknown")
        ts = _get(r, "timestamp") or datetime.min.replace(tzinfo=timezone.utc)
        prev = latest.get(name)
        prev_ts = _get(prev, "timestamp") or datetime.min.replace(tzinfo=timezone.utc) if prev else None
        if prev is None or ts >= prev_ts:
            latest[name] = r
    return latest


def _build_assessment_table_html() -> str:
    """Format the latest comprehensive health, performance & security assessment matrix."""
    try:
        import db
        assessments = db.get_latest_assessments()
        if not assessments:
            return ""
        rows = []
        for a in assessments:
            score = a.get("overall_score")
            score_str = f"{score}/100" if score is not None else "N/A"
            status = str(a.get("overall_status", "unknown")).upper()
            status_color = "#1e8449" if status == "HEALTHY" else ("#b9770e" if status == "WARNING" else "#c0392b")

            perf = a.get("performance_score")
            perf_str = f"{perf}" if perf is not None else "N/A"
            sec = a.get("security_score")
            sec_str = f"{sec}" if sec is not None else "N/A"
            dns_s = a.get("dns_score")
            dns_str = f"{dns_s}" if dns_s is not None else "N/A"
            ssl_s = a.get("ssl_score")
            ssl_str = f"{ssl_s}" if ssl_s is not None else "N/A"
            mal = str(a.get("malware_status", "not_assessed")).upper()
            assessment_details = _assessment_details_html(a)

            rows.append(
                f"<tr><td><b>{escape(str(a['site_name']))}</b></td>"
                f"<td style='color:{status_color};font-weight:bold;'>{escape(status)} ({escape(score_str)})</td>"
                f"<td>{escape(perf_str)}</td><td>{escape(sec_str)}</td><td>{escape(dns_str)}</td>"
                f"<td>{escape(ssl_str)}</td><td>{escape(mal)}</td>"
                f"<td>{escape(str(a.get('total_findings', 0)))}</td><td>{assessment_details}</td></tr>"
            )

        return (
            "<h2>🛡️ Website Health, Performance & Security Assessment Matrix</h2>"
            "<table><tr><th>Website</th><th>Health Status</th><th>Perf Score</th>"
            "<th>Security Score</th><th>DNS Health</th><th>SSL Health</th><th>Threat/Malware</th>"
            "<th>Findings</th><th>Assessment Details</th></tr>"
            + "".join(rows) + "</table>"
        )
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Daily report
# ---------------------------------------------------------------------------
def build_daily_report_html(results) -> str:
    latest = _latest_per_site(results)
    today_str = datetime.now(timezone.utc).strftime("%A, %d %B %Y")

    issues_rows = []
    expiring_rows = []
    all_rows = []

    for site_name in sorted(latest):
        r = latest[site_name]
        is_up = _get(r, "is_up", True)
        is_slow = _get(r, "is_slow", False)
        error_msg = _get(r, "error_message")
        response_time_ms = _get(r, "response_time_ms")
        ssl_expiry = _get(r, "ssl_expiry")
        domain_expiry = _get(r, "domain_expiry")
        ssl_error = _get(r, "ssl_error")
        domain_error = _get(r, "domain_error")
        override_threat = _get(r, "override_threat")
        is_bot_defender = _get(r, "is_bot_defender", False)

        if override_threat:
            status_html = f"<span class='ok'>Operational (Overridden: {escape(str(override_threat))})</span>"
        elif not is_up:
            if is_bot_defender or "403" in (error_msg or ""):
                status_html = f"<span class='bot'>Bot Defender Blocked ({escape(str(error_msg or 'HTTP 403'))})</span>"
            else:
                status_html = f"<span class='bad'>DOWN — {escape(str(error_msg or 'No response'))}</span>"
        elif is_slow:
            status_html = f"<span style='{ORANGE}'>Slow response ({response_time_ms:.0f} ms)</span>"
        else:
            status_html = "<span class='ok'>Up</span>"

        resp_ms_str = f"{response_time_ms:.1f} ms" if response_time_ms is not None else "—"

        all_rows.append(
            f"<tr><td><b>{escape(str(site_name))}</b></td><td>{status_html}</td>"
            f"<td>{escape(resp_ms_str)}</td>"
            f"<td>{_expiry_cell(ssl_expiry)}</td>"
            f"<td>{_expiry_cell(domain_expiry)}</td></tr>"
        )

        if not is_up or is_slow or ssl_error or domain_error:
            if not override_threat:
                problems = []
                if not is_up:
                    if is_bot_defender or "403" in (error_msg or ""):
                        problems.append(f"Protected by Cloudflare / Bot Defender ({escape(str(error_msg or 'HTTP 403'))})")
                    else:
                        problems.append(f"Site unreachable: {escape(str(error_msg))}")
                if is_slow:
                    problems.append(f"Slow response time: {escape(f'{response_time_ms:.0f} ms')}")
                if ssl_error:
                    problems.append(f"SSL check failed: {escape(str(ssl_error))}")
                if domain_error:
                    problems.append(f"Domain (WHOIS) check failed: {escape(str(domain_error))}")
                issues_rows.append(f"<tr><td><b>{escape(str(site_name))}</b></td><td>{'<br>'.join(problems)}</td></tr>")

        for label, dt in (("SSL certificate", ssl_expiry), ("Domain registration", domain_expiry)):
            days = _days_until(dt)
            if days is not None and days <= config.EXPIRY_WARNING_DAYS:
                expiring_rows.append(
                    f"<tr><td><b>{escape(str(site_name))}</b></td><td>{escape(label)}</td>"
                    f"<td style='{RED}'>{_fmt_date(dt)} ({days} day{'s' if days != 1 else ''} left)</td></tr>"
                )

    issues_section = (
        "<table><tr><th>Website</th><th>Issue / Threat Status</th></tr>" + "".join(issues_rows) + "</table>"
        if issues_rows else "<p class='ok'>No issues detected today. ✅</p>"
    )

    expiring_section = (
        "<table><tr><th>Website</th><th>What's expiring</th><th>Expiry Date</th></tr>"
        + "".join(expiring_rows) + "</table>"
        if expiring_rows else "<p class='ok'>Nothing expiring within the next "
                               f"{config.EXPIRY_WARNING_DAYS} days.</p>"
    )

    html = f"""
    <html><head>{STYLE}</head><body>
      <h1>Daily Website Monitoring Report — {today_str}</h1>

      <h2>⚠️ Issues & Security Threats Found Today</h2>
      {issues_section}

      {_build_assessment_table_html()}

      <h2>⏳ Hosting / Domain Expiring Within {config.EXPIRY_WARNING_DAYS} Days</h2>
      {expiring_section}

      <h2>📋 Full Monitored Sites Status Snapshot</h2>
      <table>
        <tr><th>Website</th><th>Status</th><th>Response Time</th><th>SSL Expiry</th><th>Domain Expiry</th></tr>
        {''.join(all_rows)}
      </table>

      <p style="font-size:12px;color:#888;">Automated report generated by Site Monitor Control Center.</p>
    </body></html>
    """
    return html


# ---------------------------------------------------------------------------
# Weekly report
# ---------------------------------------------------------------------------
def build_weekly_report_html(results) -> str:
    by_site = defaultdict(list)
    for r in results:
        name = _get(r, "site_name", "Unknown")
        by_site[name].append(r)

    today_str = datetime.now(timezone.utc).strftime("%A, %d %B %Y")
    rows = []

    for site_name in sorted(by_site):
        checks = sorted(by_site[site_name], key=lambda c: _get(c, "timestamp") or datetime.min.replace(tzinfo=timezone.utc))
        total = len(checks)
        downs = sum(1 for c in checks if not _get(c, "is_up", True) and not _get(c, "override_threat"))
        uptime_pct = 100.0 * (total - downs) / total if total else 100.0
        slows = sum(1 for c in checks if _get(c, "is_slow", False))
        latest = checks[-1]

        if downs == 0 and slows == 0:
            overall = "<span class='ok'>Stable</span>"
        elif downs == 0:
            overall = f"<span style='{ORANGE}'>Slow at times ({slows}x)</span>"
        else:
            overall = f"<span class='bad'>Downtime detected ({downs}x)</span>"

        ssl_exp = _get(latest, "ssl_expiry")
        dom_exp = _get(latest, "domain_expiry")

        rows.append(
            f"<tr><td><b>{escape(str(site_name))}</b></td><td>{overall}</td>"
            f"<td>{escape(f'{uptime_pct:.1f}%')}</td>"
            f"<td>{_expiry_cell(ssl_exp)}</td>"
            f"<td>{_expiry_cell(dom_exp)}</td></tr>"
        )

    table = (
        "<table><tr><th>Website</th><th>Overall Status</th><th>7-Day Uptime %</th>"
        "<th>SSL Expiry</th><th>Domain Expiry</th></tr>" + "".join(rows) + "</table>"
        if rows else "<p>No data collected this week.</p>"
    )

    html = f"""
    <html><head>{STYLE}</head><body>
      <h1>Weekly Website Monitoring Summary — Week Ending {today_str}</h1>
      {table}
      {_build_assessment_table_html()}
      <p style="font-size:12px;color:#888;">Automated report generated by Site Monitor Control Center.
      Uptime % is calculated from actual recorded website health checks.</p>
    </body></html>
    """
    return html
