from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from dotenv import load_dotenv

from ct_secure_gen import __version__
from ct_secure_gen.logging_config import get_logger, setup_logging
from ct_secure_gen.reporting.scan_artifacts import write_default_scan_artifacts
from ct_secure_gen.remote_scan import clone_git_repository, git_available, is_probably_remote_url
from ct_secure_gen.scan_run import format_scan_json, run_scan
from ct_secure_gen.terminal_findings import format_all_findings_terminal

_log = get_logger("cli")


def _cmd_scan(args: argparse.Namespace) -> int:
    raw_path = (args.path or ".").strip()
    out_path = getattr(args, "output", None)
    branch = getattr(args, "branch", None)
    branch = branch.strip() if isinstance(branch, str) and branch.strip() else None
    remote_scan = False
    scan_root_for_reports: Path

    if is_probably_remote_url(raw_path):
        if not git_available():
            print(
                "Error: scanning a remote URL requires `git` on your PATH.",
                file=sys.stderr,
            )
            return 2
        remote_scan = True
        scan_root_for_reports = Path.cwd()
        _log.info(
            "Starting scan: remote_url=%s branch=%s json_stdout=%s json_file=%s",
            raw_path,
            branch,
            args.json,
            out_path,
        )
        try:
            with TemporaryDirectory(prefix="ctsg_clone_") as tmp:
                clone_root = Path(tmp) / "repo"
                try:
                    clone_git_repository(raw_path, clone_root, branch=branch)
                except subprocess.CalledProcessError as exc:
                    detail = (exc.stderr or exc.stdout or str(exc) or "").strip()
                    print(f"Error: git clone failed:\n{detail[:4000]}", file=sys.stderr)
                    return 2
                except OSError as exc:
                    print(f"Error: clone failed: {exc}", file=sys.stderr)
                    return 2
                result = run_scan(clone_root)
        except OSError as exc:
            print(f"Error: could not create temporary clone directory: {exc}", file=sys.stderr)
            return 2
    else:
        root = Path(raw_path).expanduser()
        if not root.exists():
            print(f"Error: path does not exist: {root}", file=sys.stderr)
            return 2
        if not root.is_dir():
            print(f"Error: not a directory: {root}", file=sys.stderr)
            return 2
        scan_root_for_reports = root
        _log.info(
            "Starting scan: root=%s json_stdout=%s json_file=%s",
            root,
            args.json,
            out_path,
        )
        result = run_scan(root)
    _log.info(
        "Scan finished: files=%s findings=%s warnings=%s",
        len(result.files_discovered),
        len(result.findings),
        len(result.warnings),
    )

    extra_json = Path(out_path).expanduser() if out_path else None
    try:
        reports_dir, json_path, pdf_path = write_default_scan_artifacts(
            result,
            scan_root_for_reports=scan_root_for_reports,
            remote_scan=remote_scan,
            extra_json_output=extra_json,
        )
    except OSError as exc:
        print(f"Error: could not write scan reports: {exc}", file=sys.stderr)
        return 1
    _log.info(
        "Wrote CognitivTrust scan artifacts: dir=%s json=%s pdf=%s",
        reports_dir,
        json_path.resolve(),
        pdf_path.resolve(),
    )
    if extra_json is not None:
        _log.info("Wrote additional JSON scan result to %s", extra_json.resolve())

    if args.json:
        print(format_scan_json(result))
    else:
        findings_block = format_all_findings_terminal(result.findings)
        if findings_block:
            print(findings_block)
            print()
        print(
            "CognitivTrust scan complete.\n"
            f"  Results directory: {reports_dir}\n"
            f"  JSON: {json_path}\n"
            f"  PDF:  {pdf_path}\n"
            f"  Files: {len(result.files_discovered)}  "
            f"Findings: {len(result.findings)}  Warnings: {len(result.warnings)}"
        )
    return 0


def main() -> None:
    load_dotenv()
    setup_logging()

    parser = argparse.ArgumentParser(
        prog="ct-secure-gen",
        description="Security engine: attack-path tracing for your codebase (in development).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a project directory")
    p_scan.add_argument(
        "path",
        nargs="?",
        default=".",
        help=(
            "Project root to scan (default: current directory), or a git remote URL "
            "(https://..., http://..., git@host:path) to shallow-clone into a temp folder and scan"
        ),
    )
    p_scan.add_argument(
        "--branch",
        metavar="NAME",
        default=None,
        help="When path is a remote URL: branch to clone (default: remote default branch)",
    )
    p_scan.add_argument(
        "--json",
        action="store_true",
        help=(
            "Also print machine-readable JSON to stdout (JSON and PDF are always "
            "saved under CognitivTrust-Scan-Results by default)"
        ),
    )
    p_scan.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        default=None,
        help="Write the same JSON document to FILE (creates parent directories if needed)",
    )
    p_scan.set_defaults(func=_cmd_scan)

    args = parser.parse_args()
    code = args.func(args)
    raise SystemExit(code)


if __name__ == "__main__":
    main()
