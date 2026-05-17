"""JSON report generator."""

import json

from llm_scanner.core.models import ScanReport
from llm_scanner.reporter.base import BaseReporter


class JSONReporter(BaseReporter):
    """Generates machine-readable JSON reports."""

    @property
    def format_name(self) -> str:
        return "json"

    def generate(self, report: ScanReport) -> str:
        data = report.model_dump(mode="json")
        return json.dumps(data, ensure_ascii=False, indent=2)
