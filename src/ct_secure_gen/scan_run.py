from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ct_secure_gen import __version__
from ct_secure_gen.discovery import discover_all_scan_files
from ct_secure_gen.env_bootstrap import env_float, env_int, env_str, load_env_files
from ct_secure_gen.graph.config_graph import ConfigGraphIndex, build_config_graph
from ct_secure_gen.graph.persist import persist_config_graph, persist_graph_artifacts
from ct_secure_gen.graph.repo_index import build_repo_index
from ct_secure_gen.llm.analyze import analyze_source_file
from ct_secure_gen.llm.profiles import load_active_profile
from ct_secure_gen.logging_config import get_logger, setup_logging
from ct_secure_gen.rules.builtin import run_builtin_rules_on_files
from ct_secure_gen.rules.gitleaks import run_gitleaks_detect
from ct_secure_gen.rules.merge import (
    build_rule_hints_for_file,
    dedupe_rule_findings,
    merge_rule_and_llm_findings,
)
from ct_secure_gen.validation.attack_path import validate_findings_attack_paths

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

    files = discover_all_scan_files(root)
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    graph_artifacts: dict[str, str] = {}
    repo_index = None
    config_index: ConfigGraphIndex | None = None

    _log.info("Resolved scan root: %s", root)
    _log.info("Discovered %s scan file(s) (code + Docker/CI)", len(files))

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

    # --- Config graph (Docker / Compose / CI / K8s / nginx) ---
    if env_int("CTSG_CONFIG_GRAPH_ENABLED", 1) == 1 and files:
        try:
            max_cfg = max(10_000, env_int("CTSG_CONFIG_GRAPH_MAX_FILE_BYTES", 2_000_000))
            config_index = build_config_graph(root, files, max_bytes=max_cfg)
            graph_artifacts.update(persist_config_graph(graph_out, config_index))
        except Exception as exc:
            _log.warning("config graph failed: %s", exc)
            warnings.append(f"Config graph failed: {exc}")
            config_index = None

    # --- Rule-based detection (additive; does not replace LLM) ---
    rule_findings: list[dict[str, Any]] = []
    hints_by_rel: dict[str, str] = {}
    rules_enabled = env_int("CTSG_RULES_ENABLED", 1) == 1
    if rules_enabled and files:
        max_rule_bytes = max(10_000, env_int("CTSG_RULES_MAX_FILE_BYTES", 2_000_000))
        rule_findings = run_builtin_rules_on_files(root, files, max_bytes=max_rule_bytes)
        if env_int("CTSG_GITLEAKS_ENABLE", 1) == 1:
            gl, gl_err = run_gitleaks_detect(root)
            if gl_err:
                warnings.append(f"Rules: {gl_err}")
            rule_findings.extend(gl)
        rule_findings = dedupe_rule_findings(rule_findings)
        _log.info("Rules phase: builtin+gitleaks merged findings=%s", len(rule_findings))
        for fp in files:
            try:
                rel = str(fp.resolve().relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = str(fp)
            hints_by_rel[rel] = build_rule_hints_for_file(rel, rule_findings)

    profile = load_active_profile()
    llm_findings: list[dict[str, Any]] = []
    if profile is None:
        _log.warning("No LLM profile active; skipping model calls (set CTSG_LLM_* in .env)")
        warnings.append(
            "LLM: no active profile. Set CTSG_LLM_ACTIVE and CTSG_LLM_<n>_API_KEY / "
            "CTSG_LLM_<n>_MODEL (and PROVIDER) in .env — see .env.example."
        )
        findings = list(rule_findings)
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
            try:
                rel = str(fp.resolve().relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = str(fp)
            rh = hints_by_rel.get(rel, "")
            batch, err = analyze_source_file(
                profile=profile,
                file_path=fp,
                scan_root=root,
                timeout=timeout,
                max_file_chars=max_chars,
                repo_index=repo_index,
                rule_hints=rh if rh.strip() else None,
                config_graph=config_index,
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
            llm_findings.extend(batch)

        findings = merge_rule_and_llm_findings(rule_findings, llm_findings)

    line_counts = repo_index.file_line_counts if repo_index is not None else {}
    validate_findings_attack_paths(findings, root, line_counts)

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
                "detector_source",
                "rule_id",
                "analysis_mode",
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
