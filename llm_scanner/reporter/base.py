"""Abstract base for report generators."""

import re
from abc import ABC, abstractmethod
from pathlib import Path

from llm_scanner.core.models import ScanReport

# Characters illegal in Windows and/or problematic in filenames
_ILLEGAL_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')
_MULTI_USCORE = re.compile(r'_+')
_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


class BaseReporter(ABC):
    """Base class for all report format generators."""

    @property
    @abstractmethod
    def format_name(self) -> str:
        """Report format identifier: json, markdown, html."""
        ...

    @abstractmethod
    def generate(self, report: ScanReport) -> str:
        """Generate report content as a string."""
        ...

    @staticmethod
    def _sanitize_filename(name: str) -> str:
        """Return a Windows-safe filename stem."""
        cleaned = _ILLEGAL_CHARS.sub('_', name)
        cleaned = _MULTI_USCORE.sub('_', cleaned)
        cleaned = cleaned.strip(' ._') or 'unnamed'
        if cleaned.upper() in _RESERVED_NAMES:
            cleaned = f"{cleaned}_report"
        return cleaned[:120].rstrip(' ._') or 'unnamed'

    def save(self, report: ScanReport, output_dir: str | Path) -> Path:
        """Generate and save report to a file."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = report.timestamp.strftime("%Y%m%d_%H%M%S")
        safe_name = self._sanitize_filename(report.target.name.replace(' ', '_'))
        filename = f"llm_scan_{safe_name}_{timestamp}.{self.format_name}"
        filepath = output_dir / filename
        content = self.generate(report)
        filepath.write_text(content, encoding="utf-8")
        return filepath
