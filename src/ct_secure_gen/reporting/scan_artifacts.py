from __future__ import annotations

from datetime import datetime
from pathlib import Path

from ct_secure_gen.reporting.pdf_report import render_scan_pdf
from ct_secure_gen.scan_run import ScanResult, format_scan_json

DEFAULT_RESULTS_DIR_NAME = "CognitivTrust-Scan-Results"


def resolve_scan_results_base(scan_root: Path, *, remote_scan: bool) -> Path:
    """
    Local scan: ``<scan_root>/CognitivTrust-Scan-Results``.
    Remote URL scan (temp clone): ``<cwd>/CognitivTrust-Scan-Results`` so output survives temp cleanup.
    """
    if remote_scan:
        return (Path.cwd() / DEFAULT_RESULTS_DIR_NAME).resolve()
    return (scan_root.resolve() / DEFAULT_RESULTS_DIR_NAME).resolve()


def write_default_scan_artifacts(
    result: ScanResult,
    *,
    scan_root_for_reports: Path,
    remote_scan: bool,
    extra_json_output: Path | None = None,
) -> tuple[Path, Path, Path]:
    """
    Write timestamped JSON + PDF under the default results directory.
    Returns ``(results_dir, json_path, pdf_path)``.
    """
    base = resolve_scan_results_base(scan_root_for_reports, remote_scan=remote_scan)
    base.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = base / f"scan_{ts}.json"
    pdf_path = base / f"scan_{ts}.pdf"
    payload = format_scan_json(result)
    json_path.write_text(payload, encoding="utf-8", newline="\n")
    render_scan_pdf(result, pdf_path)
    if extra_json_output is not None:
        extra = Path(extra_json_output).expanduser()
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_text(payload, encoding="utf-8", newline="\n")
    return base, json_path, pdf_path
