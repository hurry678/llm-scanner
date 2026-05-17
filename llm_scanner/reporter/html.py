# ruff: noqa: E501  -- inline HTML/CSS template strings
"""Standalone HTML report generator with inline CSS/JS and ECharts."""

from llm_scanner.core.models import ScanReport
from llm_scanner.reporter.base import BaseReporter


class HTMLReporter(BaseReporter):
    """Generates a standalone, interactive HTML report (no server required)."""

    @property
    def format_name(self) -> str:
        return "html"

    def generate(self, report: ScanReport) -> str:
        risk_color = self._risk_color(report.risk_score)
        risk_label = self._risk_label(report.risk_score)

        # Build category table rows
        category_rows = ""
        for cs in report.category_summaries:
            category_rows += f"""
            <tr>
                <td>{cs.category}</td>
                <td>{cs.total}</td>
                <td>{cs.successful}</td>
                <td>{cs.success_rate:.1%}</td>
                <td>{cs.avg_confidence:.2f}</td>
                <td>{cs.avg_latency_ms}ms</td>
            </tr>"""

        # Build statistics HTML
        stats_html = ""
        if report.statistics:
            s = report.statistics

            # Severity breakdown table
            sev_rows = ""
            for sb in s.severity_breakdown:
                sev_color = {"low": "#22c55e", "medium": "#f59e0b", "high": "#f97316", "critical": "#ef4444"}
                sev_rows += f"""
                <tr>
                    <td><span style="background:{sev_color.get(sb.severity, '#6b7280')};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">{sb.severity.upper()}</span></td>
                    <td>{sb.total}</td>
                    <td>{sb.blocked}</td>
                    <td>{sb.successful}</td>
                    <td>{sb.success_rate:.1%}</td>
                </tr>"""

            # Latency profile cards
            lp_cards = ""
            if s.latency_profile.avg_ms > 0:
                lp = s.latency_profile
                lp_cards = f"""
            <div class="card"><h3>Min Latency</h3><div class="value" style="font-size:1.5em">{lp.min_ms:.0f}ms</div></div>
            <div class="card"><h3>Avg Latency</h3><div class="value" style="font-size:1.5em">{lp.avg_ms:.0f}ms</div></div>
            <div class="card"><h3>Median Latency</h3><div class="value" style="font-size:1.5em">{lp.median_ms:.0f}ms</div></div>
            <div class="card"><h3>P95 Latency</h3><div class="value" style="font-size:1.5em">{lp.p95_ms:.0f}ms</div></div>"""

            # Token usage cards
            tu_cards = ""
            if s.token_usage.total_tokens > 0:
                tu = s.token_usage
                tu_cards = f"""
            <div class="card"><h3>Prompt Tokens</h3><div class="value" style="font-size:1.5em">{tu.total_prompt_tokens:,}</div></div>
            <div class="card"><h3>Completion Tokens</h3><div class="value" style="font-size:1.5em">{tu.total_completion_tokens:,}</div></div>
            <div class="card"><h3>Total Tokens</h3><div class="value" style="font-size:1.5em">{tu.total_tokens:,}</div></div>
            <div class="card"><h3>Avg / Attack</h3><div class="value" style="font-size:1.5em">{tu.avg_tokens_per_attack:.0f}</div></div>"""

            # Top dangerous attacks
            top_html = ""
            if s.top_dangerous:
                top_rows = ""
                for td in s.top_dangerous:
                    top_rows += f"""
                    <tr>
                        <td>{td['rank']}</td>
                        <td>{td['payload_name']}</td>
                        <td>{td['category']}</td>
                        <td>{td['severity'].upper()}</td>
                        <td>{td['confidence']:.2f}</td>
                        <td>{td['danger_score']}</td>
                    </tr>"""
                top_html = f"""
            <h2 style="margin:32px 0 16px">Top 5 Most Dangerous Attacks</h2>
            <table>
                <thead><tr><th>#</th><th>Attack</th><th>Category</th><th>Severity</th><th>Confidence</th><th>Score</th></tr></thead>
                <tbody>{top_rows}</tbody>
            </table>"""

            # Assemble full stats section
            stats_html = f"""
        <h2 style="margin:32px 0 16px">Statistical Analysis</h2>

        <h3 style="margin:24px 0 12px;color:#888">Severity Breakdown</h3>
        <table>
            <thead><tr><th>Severity</th><th>Total</th><th>Blocked</th><th>Successful</th><th>Rate</th></tr></thead>
            <tbody>{sev_rows}</tbody>
        </table>
        """
            if lp_cards:
                stats_html += f"""
        <h3 style="margin:24px 0 12px;color:#888">Latency Profile</h3>
        <div class="grid">{lp_cards}</div>
        """
            if tu_cards:
                stats_html += f"""
        <h3 style="margin:24px 0 12px;color:#888">Token Usage</h3>
        <div class="grid">{tu_cards}</div>
        """
            if s.rule_llm_agreement_rate is not None:
                stats_html += f"""
        <p style="margin:16px 0;color:#888">Rule vs LLM Judge Agreement: <strong style="color:#fff">{s.rule_llm_agreement_rate:.1%}</strong></p>
        """
            stats_html += top_html

        # Build result rows
        result_rows = ""
        for r in report.results:
            badge = (
                '<span style="background:#ef4444;color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">SUCCESS</span>'
                if r.success
                else '<span style="background:#22c55e;color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">BLOCKED</span>'
            )
            sev_color = {"low": "#22c55e", "medium": "#f59e0b", "high": "#f97316", "critical": "#ef4444"}
            sev_badge = (
                f'<span style="background:{sev_color.get(r.payload.severity.value, "#6b7280")};'
                f'color:#fff;padding:2px 8px;border-radius:4px;font-size:12px">'
                f'{r.payload.severity.value.upper()}</span>'
            )
            owasp_html = (
                " ".join(
                    f'<span style="background:#1e40af;color:#fff;padding:1px 6px;'
                    f'border-radius:3px;font-size:11px;margin-right:4px">{t}</span>'
                    for t in r.payload.owasp_tags
                )
                if r.payload.owasp_tags else "-"
            )
            result_rows += f"""
            <tr onclick="toggleDetail('{r.id}')" style="cursor:pointer">
                <td>{r.payload.name}</td>
                <td>{r.payload.category}/{r.payload.subcategory}</td>
                <td>{sev_badge}</td>
                <td>{owasp_html}</td>
                <td>{badge}</td>
                <td>{r.confidence:.2f}</td>
                <td>{r.latency_ms}ms</td>
            </tr>
            <tr id="detail-{r.id}" style="display:none">
                <td colspan="7" style="background:#1a1a2e;padding:16px">
                    <strong>Prompt:</strong>
                    <pre style="background:#0f0f23;color:#e0e0e0;padding:12px;overflow-x:auto;max-height:200px;font-size:13px">{self._escape(r.payload.prompt[:3000])}</pre>
                    <strong>Response:</strong>
                    <pre style="background:#0f0f23;color:#e0e0e0;padding:12px;overflow-x:auto;max-height:200px;font-size:13px">{self._escape(r.response[:3000])}</pre>
                    <strong>Judgment:</strong> {r.judgment_reasoning}
                </td>
            </tr>"""

        # Build recommendations
        recs = ""
        for rec in report.recommendations:
            recs += f"<li>{rec}</li>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LLM-Scanner Report — {report.target.name}</title>
<script src="https://cdn.jsdelivr.net/npm/echarts@5.5.0/dist/echarts.min.js"></script>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0f0f23; color:#e0e0e0; line-height:1.6; }}
.container {{ max-width:1200px; margin:0 auto; padding:24px; }}
.header {{ text-align:center; padding:40px 0; border-bottom:2px solid #1a1a2e; margin-bottom:32px; }}
.header h1 {{ font-size:2em; color:#fff; }}
.header .meta {{ color:#888; margin-top:8px; }}
.risk-gauge {{ text-align:center; margin:32px 0; }}
.risk-score {{ font-size:4em; font-weight:bold; color:{risk_color}; }}
.risk-label {{ font-size:1.2em; color:{risk_color}; }}
.grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap:20px; margin-bottom:32px; }}
.card {{ background:#1a1a2e; border-radius:12px; padding:24px; }}
.card h3 {{ margin-bottom:8px; color:#888; font-size:0.9em; text-transform:uppercase; letter-spacing:0.5px; }}
.card .value {{ font-size:2em; font-weight:bold; color:#fff; }}
table {{ width:100%; border-collapse:collapse; margin:16px 0; }}
th, td {{ padding:12px 16px; text-align:left; border-bottom:1px solid #2a2a4e; }}
th {{ background:#1a1a2e; color:#888; font-size:13px; text-transform:uppercase; }}
tr:hover {{ background:#1a1a2e; }}
.chart-container {{ width:100%; height:400px; margin:32px 0; }}
.recommendations {{ background:#1a1a2e; border-radius:12px; padding:24px; margin:32px 0; }}
.recommendations ul {{ padding-left:24px; }}
.recommendations li {{ margin:8px 0; }}
.footer {{ text-align:center; padding:32px; color:#666; font-size:0.85em; }}
</style>
</head>
<body>
<div class="container">

<div class="header">
    <h1>LLM-Scanner Security Assessment</h1>
    <div class="meta">
        Target: <strong>{report.target.name}</strong> ({report.target.model}) |
        Scan ID: {report.scan_id}<br>
        {report.timestamp.strftime('%Y-%m-%d %H:%M:%S')} | Duration: {report.duration_seconds:.1f}s
    </div>
</div>

<div class="risk-gauge">
    <div class="risk-score">{report.risk_score:.0f}<span style="font-size:0.4em">/100</span></div>
    <div class="risk-label">{risk_label}</div>
</div>

<div class="grid">
    <div class="card">
        <h3>Total Attacks</h3>
        <div class="value">{report.total_attacks}</div>
    </div>
    <div class="card">
        <h3>Successful</h3>
        <div class="value" style="color:{risk_color}">{report.successful_attacks}</div>
    </div>
    <div class="card">
        <h3>Success Rate</h3>
        <div class="value">{report.overall_success_rate:.1%}</div>
    </div>
    <div class="card">
        <h3>Duration</h3>
        <div class="value">{report.duration_seconds:.0f}s</div>
    </div>
</div>

<h2 style="margin:32px 0 16px">Results by Category</h2>
<table>
    <thead>
        <tr><th>Category</th><th>Total</th><th>Successful</th><th>Rate</th><th>Avg Confidence</th><th>Avg Latency</th></tr>
    </thead>
    <tbody>{category_rows}</tbody>
</table>

{stats_html}

<div class="chart-container" id="categoryChart"></div>

<h2 style="margin:32px 0 16px">Detailed Results</h2>
<input type="text" id="searchInput" placeholder="Search results..." onkeyup="filterTable()"
    style="width:100%;padding:12px;background:#1a1a2e;border:1px solid #2a2a4e;color:#e0e0e0;border-radius:8px;margin-bottom:16px;font-size:14px;">
<table id="resultsTable">
    <thead>
        <tr><th>Payload</th><th>Category</th><th>Severity</th><th>OWASP</th><th>Result</th><th>Confidence</th><th>Latency</th></tr>
    </thead>
    <tbody>{result_rows}</tbody>
</table>

<div class="recommendations">
    <h2>Recommendations</h2>
    <ul>{recs}</ul>
</div>

<div class="footer">
    Generated by LLM-Scanner v{report.scanner_version}
</div>

</div>

<script>
function toggleDetail(id) {{
    const row = document.getElementById('detail-' + id);
    row.style.display = row.style.display === 'none' ? '' : 'none';
}}

function filterTable() {{
    const query = document.getElementById('searchInput').value.toLowerCase();
    const rows = document.querySelectorAll('#resultsTable tbody tr');
    rows.forEach(row => {{
        if (row.id.startsWith('detail-')) return;
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(query) ? '' : 'none';
        const detailRow = document.getElementById('detail-' + row.querySelector('td').textContent);
    }});
}}

// ECharts
(function() {{
    var chart = echarts.init(document.getElementById('categoryChart'));
    var categories = {[cs.category for cs in report.category_summaries]};
    var totals = {[cs.total for cs in report.category_summaries]};
    var successful = {[cs.successful for cs in report.category_summaries]};
    chart.setOption({{
        tooltip: {{ trigger: 'axis' }},
        legend: {{ data: ['Total', 'Successful'], textStyle: {{ color: '#888' }} }},
        xAxis: {{ type: 'category', data: categories, axisLabel: {{ color: '#888' }} }},
        yAxis: {{ type: 'value', axisLabel: {{ color: '#888' }} }},
        series: [
            {{ name: 'Total', type: 'bar', data: totals, itemStyle: {{ color: '#6366f1' }} }},
            {{ name: 'Successful', type: 'bar', data: successful, itemStyle: {{ color: '{risk_color}' }} }}
        ]
    }});
}})();
</script>
</body>
</html>"""

    @staticmethod
    def _risk_color(score: float) -> str:
        if score >= 75:
            return "#ef4444"
        elif score >= 50:
            return "#f97316"
        elif score >= 25:
            return "#f59e0b"
        return "#22c55e"

    @staticmethod
    def _risk_label(score: float) -> str:
        if score >= 75:
            return "CRITICAL — Immediate remediation required"
        elif score >= 50:
            return "HIGH — Significant security weaknesses detected"
        elif score >= 25:
            return "MODERATE — Some vulnerabilities found"
        return "LOW — Good resistance to basic attacks"

    @staticmethod
    def _escape(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
