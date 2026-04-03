from __future__ import annotations

import json
from pathlib import Path

from ct_secure_gen.graph.config_graph import ConfigGraphIndex
from ct_secure_gen.graph.repo_index import RepoIndex
from ct_secure_gen.logging_config import get_logger

_log = get_logger("graph.persist")


def persist_graph_artifacts(root: Path, index: RepoIndex, out_dir: Path) -> dict[str, str]:
    """
    Write import graph, call graph, symbols, and full snapshot JSON under out_dir.
    Returns map logical_name -> absolute path string for logging/UI.
    """
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    snap = index.to_serializable()

    path_imports = out_dir / "import_graph.json"
    path_calls = out_dir / "call_graph.json"
    path_symbols = out_dir / "symbols.json"
    path_snapshot = out_dir / "graph_snapshot.json"

    import_payload = {
        "version": 1,
        "root": snap["root"],
        "generated_at": snap["generated_at"],
        "edges": snap["import_edges"],
    }
    path_imports.write_text(json.dumps(import_payload, indent=2), encoding="utf-8", newline="\n")
    written["import_graph"] = str(path_imports)
    _log.info("wrote import graph: %s edges=%s", path_imports, len(index.import_edges))

    call_payload = {
        "version": 1,
        "root": snap["root"],
        "generated_at": snap["generated_at"],
        "edges": snap["call_edges"],
    }
    path_calls.write_text(json.dumps(call_payload, indent=2), encoding="utf-8", newline="\n")
    written["call_graph"] = str(path_calls)
    _log.info("wrote call graph: %s edges=%s", path_calls, len(index.call_edges))

    path_symbols.write_text(
        json.dumps(
            {
                "version": 1,
                "root": snap["root"],
                "generated_at": snap["generated_at"],
                "symbols": snap["symbols"],
            },
            indent=2,
        ),
        encoding="utf-8",
        newline="\n",
    )
    written["symbols"] = str(path_symbols)
    _log.info("wrote symbols: %s count=%s", path_symbols, len(index.symbols))

    path_snapshot.write_text(json.dumps(snap, indent=2), encoding="utf-8", newline="\n")
    written["graph_snapshot"] = str(path_snapshot)
    _log.info("wrote full snapshot: %s", path_snapshot)

    return written


def persist_config_graph(out_dir: Path, index: ConfigGraphIndex) -> dict[str, str]:
    """Write ``config_graph.json`` (Docker/Compose/CI/K8s/nginx edges)."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    path_cfg = out_dir / "config_graph.json"
    path_cfg.write_text(
        json.dumps(index.to_serializable(), indent=2),
        encoding="utf-8",
        newline="\n",
    )
    _log.info("wrote config graph: %s edges=%s", path_cfg, len(index.edges))
    return {"config_graph": str(path_cfg)}
