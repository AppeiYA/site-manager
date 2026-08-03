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

import config

RED = "color:#c0392b;font-weight:bold;"
GREEN = "color:#1e8449;font-weight:bold;"
ORANGE = "color:#b9770e;font-weight:bold;"

STYLE = """
<style>
  body { font-family: Arial, Helvetica, sans-serif; color:#222; }
  table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
  th, td { border: 1px solid #ddd; padding: 8px; text-align: left; font-size: 13px; }
  th { background-color: #2c3e50; color: #fff; }
  tr:nth-child(even) { background-color: #f7f7f7; }
  h2 { color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom: 4px; }
  .ok { color:#1e8449; }
  .bad { color:#c0392b; font-weight:bold; }
</style>
"""


def _fmt_date(dt):
    if dt is None:
        return "Unknown"
    return dt.strftime("%A, %d %B %Y")


def _days_until(dt):
    if dt is None:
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


def _latest_per_site(results):
    """Collapse a list of CheckResult rows to the most recent one per site."""
    latest = {}
    for r in results:
        prev = latest.get(r.site_name)
        if prev is None or r.timestamp > prev.timestamp:
            latest[r.site_name] = r
    return latest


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

        if not r.is_up:
            status_html = f"<span class='bad'>DOWN — {r.error_message or 'no response'}</span>"
        elif r.is_slow:
            status_html = f"<span style='{ORANGE}'>Slow response ({r.response_time_ms:.0f} ms)</span>"
        else:
            status_html = "<span class='ok'>Up</span>"

        all_rows.append(
            f"<tr><td>{site_name}</td><td>{status_html}</td>"
            f"<td>{r.response_time_ms if r.response_time_ms is not None else '—'} ms</td>"
            f"<td>{_expiry_cell(r.ssl_expiry)}</td>"
            f"<td>{_expiry_cell(r.domain_expiry)}</td></tr>"
        )

        if not r.is_up or r.is_slow or r.ssl_error or r.domain_error:
            problems = []
            if not r.is_up:
                problems.append(f"Site unreachable: {r.error_message}")
            if r.is_slow:
                problems.append(f"Slow response time: {r.response_time_ms:.0f} ms")
            if r.ssl_error:
                problems.append(f"SSL check failed: {r.ssl_error}")
            if r.domain_error:
                problems.append(f"Domain (WHOIS) check failed: {r.domain_error}")
            issues_rows.append(f"<tr><td>{site_name}</td><td>{'<br>'.join(problems)}</td></tr>")

        for label, dt in (("SSL certificate", r.ssl_expiry), ("Domain registration", r.domain_expiry)):
            days = _days_until(dt)
            if days is not None and days <= config.EXPIRY_WARNING_DAYS:
                expiring_rows.append(
                    f"<tr><td>{site_name}</td><td>{label}</td>"
                    f"<td style='{RED}'>{_fmt_date(dt)} ({days} day{'s' if days != 1 else ''} left)</td></tr>"
                )

    issues_section = (
        "<table><tr><th>Website</th><th>Issue(s)</th></tr>" + "".join(issues_rows) + "</table>"
        if issues_rows else "<p class='ok'>No issues detected today. ✅</p>"
    )

    expiring_section = (
        "<table><tr><th>Website</th><th>What's expiring</th><th>Expiry</th></tr>"
        + "".join(expiring_rows) + "</table>"
        if expiring_rows else "<p class='ok'>Nothing expiring within the next "
                               f"{config.EXPIRY_WARNING_DAYS} days.</p>"
    )

    html = f"""
    <html><head>{STYLE}</head><body>
      <h1>Daily Website Monitoring Report — {today_str}</h1>

      <h2>⚠️ Issues found today</h2>
      {issues_section}

      <h2>⏳ Hosting / domain expiring within {config.EXPIRY_WARNING_DAYS} days</h2>
      {expiring_section}

      <h2>📋 Full status snapshot</h2>
      <table>
        <tr><th>Website</th><th>Status</th><th>Response time</th><th>SSL expiry</th><th>Domain expiry</th></tr>
        {''.join(all_rows)}
      </table>

      <p style="font-size:12px;color:#888;">Automated report generated by the site monitor.</p>
    </body></html>
    """
    return html


# ---------------------------------------------------------------------------
# Weekly report
# ---------------------------------------------------------------------------
def build_weekly_report_html(results) -> str:
    by_site = defaultdict(list)
    for r in results:
        by_site[r.site_name].append(r)

    today_str = datetime.now(timezone.utc).strftime("%A, %d %B %Y")
    rows = []

    for site_name in sorted(by_site):
        checks = sorted(by_site[site_name], key=lambda r: r.timestamp)
        total = len(checks)
        downs = sum(1 for c in checks if not c.is_up)
        uptime_pct = 100.0 * (total - downs) / total if total else 0.0
        slows = sum(1 for c in checks if c.is_slow)
        latest = checks[-1]

        if downs == 0 and slows == 0:
            overall = "<span class='ok'>Stable</span>"
        elif downs == 0:
            overall = f"<span style='{ORANGE}'>Slow at times ({slows}x)</span>"
        else:
            overall = f"<span class='bad'>Downtime detected ({downs}x)</span>"

        rows.append(
            f"<tr><td>{site_name}</td><td>{overall}</td>"
            f"<td>{uptime_pct:.1f}%</td>"
            f"<td>{_expiry_cell(latest.ssl_expiry)}</td>"
            f"<td>{_expiry_cell(latest.domain_expiry)}</td></tr>"
        )

    table = (
        "<table><tr><th>Website</th><th>Overall status</th><th>Uptime (checks passed)</th>"
        "<th>SSL expiry</th><th>Domain expiry</th></tr>" + "".join(rows) + "</table>"
        if rows else "<p>No data collected this week.</p>"
    )

    html = f"""
    <html><head>{STYLE}</head><body>
      <h1>Weekly Website Monitoring Summary — week ending {today_str}</h1>
      {table}
      <p style="font-size:12px;color:#888;">Automated report generated by the site monitor.
      Uptime % is based on the daily checks recorded this week, not continuous monitoring.</p>
    </body></html>
    """
    return html
