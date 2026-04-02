from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ct_secure_gen import __version__
from ct_secure_gen.discovery import discover_source_files
from ct_secure_gen.env_bootstrap import env_float, env_int, env_str, load_env_files
from ct_secure_gen.graph.persist import persist_graph_artifacts
from ct_secure_gen.graph.repo_index import build_repo_index
from ct_secure_gen.llm.analyze import analyze_source_file
from ct_secure_gen.llm.profiles import load_active_profile
from ct_secure_gen.logging_config import get_logger, setup_logging

_log = get_logger("scan")


@dataclass(frozen=True)
class ScanResult:
    """Top-level scan output; extended as the engine adds findings and attack stories."""

    version: str
    tool: str
    root: str
    files_discovered: list[str]
    findings: list[dict[str, Any]]
    warnings: list[str] = field(default_factory=list)
    graph_artifacts: dict[str, str] = field(default_factory=dict)

    def to_json_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_scan(root: Path) -> ScanResult:
    root = root.resolve()
    load_env_files(root)
    setup_logging()

    files = discover_source_files(root)
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    graph_artifacts: dict[str, str] = {}

    _log.info("Resolved scan root: %s", root)
    _log.info("Discovered %s source file(s)", len(files))

    # --- Phase A: repo-wide index (always, for inspectable graphs + prompt context) ---
    graph_dir_name = env_str("CTSG_GRAPH_DIR", ".ctsg")
    graph_out = root / graph_dir_name
    _log.info("Phase A: building static repo index (imports, symbols, call edges) into %s", graph_out)
    try:
        repo_index = build_repo_index(root, files)
        graph_artifacts = persist_graph_artifacts(root, repo_index, graph_out)
        _log.info(
            "Phase A complete: import_edges=%s call_edges=%s symbols=%s artifact_keys=%s",
            len(repo_index.import_edges),
            len(repo_index.call_edges),
            len(repo_index.symbols),
            list(graph_artifacts.keys()),
        )
        for logical, path in graph_artifacts.items():
            _log.info("graph artifact [%s] -> %s", logical, path)
    except Exception as exc:
        _log.exception("Phase A repo index failed: %s", exc)
        warnings.append(f"Graph index failed (scan continues without graph context): {exc}")
        repo_index = None

    profile = load_active_profile()
    if profile is None:
        _log.warning("No LLM profile active; skipping model calls (set CTSG_LLM_* in .env)")
        warnings.append(
            "LLM: no active profile. Set CTSG_LLM_ACTIVE and CTSG_LLM_<n>_API_KEY / "
            "CTSG_LLM_<n>_MODEL (and PROVIDER) in .env — see .env.example."
        )
    else:
        _log.info(
            "Phase B: per-file LLM analysis with graph context (if index ok): profile=%s provider=%s model=%s",
            profile.index,
            profile.provider,
            profile.model,
        )
        max_files = env_int("CTSG_LLM_MAX_FILES", 100)
        max_chars = env_int("CTSG_LLM_MAX_FILE_CHARS", 120_000)
        timeout = env_float("CTSG_LLM_TIMEOUT", 120.0)
        _log.debug(
            "LLM limits: max_files=%s max_file_chars=%s timeout=%ss",
            max_files,
            max_chars,
            timeout,
        )

        if max_files <= 0:
            to_scan = files
        else:
            to_scan = files[:max_files]
            if len(files) > max_files:
                _log.warning(
                    "File cap: analyzing %s of %s files (CTSG_LLM_MAX_FILES)",
                    max_files,
                    len(files),
                )
                warnings.append(
                    f"LLM: scanning {max_files} of {len(files)} files (CTSG_LLM_MAX_FILES)."
                )

        total = len(to_scan)
        for i, fp in enumerate(to_scan, start=1):
            _log.info("LLM request [%s/%s]: %s", i, total, fp)
            batch, err = analyze_source_file(
                profile=profile,
                file_path=fp,
                scan_root=root,
                timeout=timeout,
                max_file_chars=max_chars,
                repo_index=repo_index,
            )
            if err:
                _log.warning("%s", err)
                warnings.append(err)
            else:
                _log.info(
                    "LLM done [%s/%s]: %s finding(s) for %s",
                    i,
                    total,
                    len(batch),
                    fp.name,
                )
            findings.extend(batch)

    return ScanResult(
        version=__version__,
        tool="ct-secure-gen",
        root=str(root),
        files_discovered=[str(p) for p in files],
        findings=findings,
        warnings=warnings,
        graph_artifacts=graph_artifacts,
    )


def format_scan_json(result: ScanResult) -> str:
    return json.dumps(result.to_json_dict(), indent=2)


def format_scan_text(result: ScanResult) -> str:
    lines = [
        f"ct-secure-gen {result.version}",
        f"Root: {result.root}",
        f"Source files discovered: {len(result.files_discovered)}",
    ]
    if result.graph_artifacts:
        lines.append("")
        lines.append("Graph artifacts (import + call graphs, symbols, snapshot):")
        for k, v in sorted(result.graph_artifacts.items()):
            lines.append(f"  {k}: {v}")
    if result.files_discovered:
        lines.append("")
        for f in result.files_discovered:
            lines.append(f"  {f}")
    lines.append("")
    lines.append(f"Findings: {len(result.findings)}")
    if result.findings:
        lines.append("")
        for i, fin in enumerate(result.findings, start=1):
            title = fin.get("title", "(untitled)")
            lines.append(f"--- Finding {i}: {title} ---")
            for key in (
                "severity",
                "confidence",
                "source_file",
                "prompt_version",
                "dataflow",
                "entry_point",
                "sink",
                "what_happens",
                "damage",
                "exploitable",
                "exploitable_reason",
                "fix",
            ):
                if key in fin and fin[key] not in (None, ""):
                    lines.append(f"  {key}: {fin[key]}")
            apv = fin.get("attack_path_validation")
            if isinstance(apv, dict) and apv:
                lines.append(f"  attack_path_validation: {apv}")
            ap = fin.get("attack_path")
            if isinstance(ap, list) and ap:
                lines.append("  attack_path:")
                for step in ap:
                    if isinstance(step, dict):
                        lines.append(f"    - {step}")
                    else:
                        lines.append(f"    - {step}")
            lines.append("")
    if result.warnings:
        lines.append("Warnings:")
        for w in result.warnings:
            lines.append(f"  - {w}")
    return "\n".join(lines)
