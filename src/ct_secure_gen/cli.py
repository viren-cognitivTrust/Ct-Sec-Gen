from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dotenv import load_dotenv

from ct_secure_gen import __version__
from ct_secure_gen.logging_config import get_logger, setup_logging
from ct_secure_gen.scan_run import format_scan_json, format_scan_text, run_scan

_log = get_logger("cli")


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser()
    if not root.exists():
        print(f"Error: path does not exist: {root}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"Error: not a directory: {root}", file=sys.stderr)
        return 2

    out_path = getattr(args, "output", None)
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

    if out_path:
        path = Path(out_path).expanduser()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(format_scan_json(result), encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"Error: could not write JSON output file: {path}: {exc}", file=sys.stderr)
            return 1
        _log.info("Wrote JSON scan result to %s", path.resolve())

    if args.json:
        print(format_scan_json(result))
    else:
        print(format_scan_text(result))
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
        help="Project root to scan (default: current directory)",
    )
    p_scan.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON summary to stdout",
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
