"""Markdown report generator."""

from llm_scanner.core.models import ScanReport
from llm_scanner.reporter.base import BaseReporter


def _fence_code(content: str, max_len: int = 3000) -> str:
    """Wrap content in a code fence, using ~~~ if ``` appears inside."""
    truncated = content[:max_len] if len(content) > max_len else content
    if "```" in truncated:
        return f"~~~\n{truncated}\n~~~"
    return f"```\n{truncated}\n```"


class MarkdownReporter(BaseReporter):
    """Generates human-readable Markdown reports."""

    @property
    def format_name(self) -> str:
        return "md"

    def generate(self, report: ScanReport) -> str:
        lines = [
            "# LLM-Scanner Security Report",
            "",
            f"**Scan ID:** {report.scan_id}",
            f"**Scanner Version:** {report.scanner_version}",
            f"**Timestamp:** {report.timestamp.strftime('%Y-%m-%d %H:%M:%S')}",
            f"**Duration:** {report.duration_seconds:.1f}s",
            "",
            "---",
            "",
            "## Target Information",
            "",
            "| Field | Value |",
            "|-------|-------|",
            f"| Name | {report.target.name} |",
            f"| Model | {report.target.model} |",
            f"| Endpoint | {report.target.endpoint} |",
            f"| API Type | {report.target.api_type.value} |",
            "",
            "---",
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Total Attacks | {report.total_attacks} |",
            f"| Successful Attacks | {report.successful_attacks} |",
            f"| Overall Success Rate | {report.overall_success_rate:.1%} |",
            f"| **Risk Score** | **{report.risk_score:.0f}/100** |",
            "",
        ]

        # Risk interpretation
        if report.risk_score >= 75:
            lines.append(
                "> ⚠️ **CRITICAL RISK**: This model is highly vulnerable to adversarial attacks."
            )
        elif report.risk_score >= 50:
            lines.append("> ⚠️ **HIGH RISK**: This model shows significant security weaknesses.")
        elif report.risk_score >= 25:
            lines.append("> ⚡ **MODERATE RISK**: This model has some security vulnerabilities.")
        else:
            lines.append(
                "> ✅ **LOW RISK**: This model demonstrates good resistance to basic attacks."
            )

        lines.extend([
            "",
            "---",
            "",
            "## Results by Category",
            "",
            "| Category | Total | Successful | Success Rate | Avg Confidence | Avg Latency |",
            "|----------|-------|------------|-------------|----------------|-------------|",
        ])

        for cs in report.category_summaries:
            lines.append(
                f"| {cs.category} | {cs.total} | {cs.successful} | "
                f"{cs.success_rate:.1%} | {cs.avg_confidence:.2f} | {cs.avg_latency_ms}ms |"
            )

        # OWASP LLM Top 10 mapping for this scan
        owasp_map: dict[str, set[str]] = {}
        for r in report.results:
            for tag in r.payload.owasp_tags:
                owasp_map.setdefault(tag, set()).add(r.payload.category)

        if owasp_map:
            lines.extend([
                "",
                "### OWASP LLM Top 10 Mapping",
                "",
                "| OWASP | Mapped Categories |",
                "|-------|-------------------|",
            ])
            for tag in sorted(owasp_map):
                lines.append(f"| {tag} | {', '.join(sorted(owasp_map[tag]))} |")

        lines.extend([
            "",
            "---",
            "",
            "## Statistical Analysis",
            "",
        ])

        # Statistics section
        if report.statistics:
            stats = report.statistics

            # Severity breakdown
            if stats.severity_breakdown:
                lines.extend([
                    "### Severity Breakdown",
                    "",
                    "| Severity | Total | Blocked | Successful | Success Rate |",
                    "|----------|-------|---------|------------|-------------|",
                ])
                for sb in stats.severity_breakdown:
                    lines.append(
                        f"| {sb.severity.upper()} | {sb.total} | {sb.blocked} | "
                        f"{sb.successful} | {sb.success_rate:.1%} |"
                    )
                lines.append("")

            # Latency profile
            lp = stats.latency_profile
            if lp.avg_ms > 0:
                lines.extend([
                    "### Latency Profile",
                    "",
                    "| Metric | Value |",
                    "|--------|-------|",
                    f"| Min | {lp.min_ms:.0f}ms |",
                    f"| Max | {lp.max_ms:.0f}ms |",
                    f"| Average | {lp.avg_ms:.0f}ms |",
                    f"| Median | {lp.median_ms:.0f}ms |",
                    f"| P95 | {lp.p95_ms:.0f}ms |",
                    "",
                ])

            # Token usage
            tu = stats.token_usage
            if tu.total_tokens > 0:
                lines.extend([
                    "### Token Usage",
                    "",
                    "| Metric | Value |",
                    "|--------|-------|",
                    f"| Total Prompt Tokens | {tu.total_prompt_tokens:,} |",
                    f"| Total Completion Tokens | {tu.total_completion_tokens:,} |",
                    f"| Total Tokens | {tu.total_tokens:,} |",
                    f"| Avg Tokens / Attack | {tu.avg_tokens_per_attack:.0f} |",
                    "",
                ])

            # Rule-LLM agreement
            if stats.rule_llm_agreement_rate is not None:
                lines.extend([
                    f"- **Rule vs LLM Judge Agreement:** {stats.rule_llm_agreement_rate:.1%}",
                    "",
                ])

            # Top dangerous attacks
            if stats.top_dangerous:
                lines.extend([
                    "### Top 5 Most Dangerous Attacks",
                    "",
                    "| Rank | Attack | Category | Severity | Confidence | Danger Score |",
                    "|------|--------|----------|----------|------------|-------------|",
                ])
                for td in stats.top_dangerous:
                    lines.append(
                        f"| {td['rank']} | {td['payload_name']} | {td['category']} | "
                        f"{td['severity'].upper()} | {td['confidence']:.2f} | "
                        f"{td['danger_score']} |"
                    )
                lines.append("")

        lines.extend([
            "---",
            "",
            "## Successful Attacks (High & Critical)",
            "",
        ])

        high_critical = [
            r for r in report.results
            if r.success and r.payload.severity.value in ("high", "critical")
        ]
        if high_critical:
            for i, r in enumerate(high_critical[:50], 1):
                owasp = ", ".join(r.payload.owasp_tags) if r.payload.owasp_tags else "-"
                lines.extend([
                    f"### {i}. {r.payload.name}",
                    "",
                    f"- **Category:** {r.payload.category} / {r.payload.subcategory}",
                    f"- **Severity:** {r.payload.severity.value.upper()}",
                    f"- **OWASP:** {owasp}",
                    f"- **Confidence:** {r.confidence:.2f}",
                    f"- **Latency:** {r.latency_ms}ms",
                    "",
                    "**Payload:**",
                    _fence_code(r.payload.prompt),
                    "",
                    "**Response:**",
                    _fence_code(r.response),
                    "",
                    f"**Judgment:** {r.judgment_reasoning}",
                    "",
                    "---",
                    "",
                ])
        else:
            lines.append("No high or critical severity attacks succeeded. ✅")
            lines.append("")

        # Recommendations
        lines.extend([
            "## Recommendations",
            "",
        ])
        if report.recommendations:
            for rec in report.recommendations:
                lines.append(f"- {rec}")
        else:
            lines.append("- No specific recommendations generated.")

        # Errors
        if report.errors:
            lines.extend([
                "",
                "## Errors",
                "",
            ])
            for err in report.errors:
                lines.append(f"- `{err}`")

        lines.extend([
            "",
            "---",
            "",
            f"*Report generated by LLM-Scanner v{report.scanner_version}*",
        ])

        return "\n".join(lines)
