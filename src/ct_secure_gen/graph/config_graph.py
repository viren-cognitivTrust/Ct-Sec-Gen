from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ct_secure_gen.logging_config import get_logger

_log = get_logger("graph.config")


def _posix_rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _add_edge(
    edges: list[dict[str, Any]],
    *,
    file: str,
    line: int,
    category: str,
    summary: str,
    ref: str | None = None,
) -> None:
    e: dict[str, Any] = {"file": file, "line": line, "category": category, "summary": summary}
    if ref:
        e["ref"] = ref
    edges.append(e)


def _extract_dockerfile(text: str, rel: str, edges: list[dict[str, Any]]) -> None:
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if not parts:
            continue
        cmd = parts[0].upper()
        if cmd == "FROM" and len(parts) >= 2:
            _add_edge(edges, file=rel, line=i, category="dockerfile_from", summary=line, ref=parts[1])
        elif cmd in ("COPY", "ADD") and len(parts) >= 2:
            _add_edge(edges, file=rel, line=i, category=f"dockerfile_{cmd.lower()}", summary=line, ref=" ".join(parts[1:]))
        elif cmd == "ARG" and len(parts) >= 2:
            _add_edge(edges, file=rel, line=i, category="dockerfile_arg", summary=line)
        elif cmd == "ENV":
            _add_edge(edges, file=rel, line=i, category="dockerfile_env", summary=line)


def _extract_compose(data: Any, rel: str, edges: list[dict[str, Any]], *, line_base: int = 1) -> None:
    if not isinstance(data, dict):
        return
    services = data.get("services")
    if not isinstance(services, dict):
        return
    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        if "image" in svc:
            _add_edge(
                edges,
                file=rel,
                line=line_base,
                category="compose_service_image",
                summary=f"service {svc_name} -> image {svc['image']}",
                ref=str(svc["image"]),
            )
        if "build" in svc:
            b = svc["build"]
            ref = str(b) if isinstance(b, str) else str(b.get("context", b)) if isinstance(b, dict) else str(b)
            _add_edge(
                edges,
                file=rel,
                line=line_base,
                category="compose_service_build",
                summary=f"service {svc_name} -> build {ref}",
                ref=ref,
            )
        if "env_file" in svc:
            ef = svc["env_file"]
            if isinstance(ef, list):
                for x in ef:
                    _add_edge(
                        edges,
                        file=rel,
                        line=line_base,
                        category="compose_env_file",
                        summary=f"service {svc_name} -> env_file {x}",
                        ref=str(x),
                    )
            else:
                _add_edge(
                    edges,
                    file=rel,
                    line=line_base,
                    category="compose_env_file",
                    summary=f"service {svc_name} -> env_file {ef}",
                    ref=str(ef),
                )
        if "ports" in svc:
            _add_edge(
                edges,
                file=rel,
                line=line_base,
                category="compose_ports",
                summary=f"service {svc_name} -> ports {svc['ports']!r}",
            )
        if "volumes" in svc:
            _add_edge(
                edges,
                file=rel,
                line=line_base,
                category="compose_volumes",
                summary=f"service {svc_name} -> volumes configured",
            )


def _walk_k8s_container(
    container: dict[str, Any],
    rel: str,
    line: int,
    edges: list[dict[str, Any]],
    ctx: str,
) -> None:
    name = container.get("name", "?")
    img = container.get("image")
    if img:
        _add_edge(
            edges,
            file=rel,
            line=line,
            category="k8s_container_image",
            summary=f"{ctx} container {name} -> image {img}",
            ref=str(img),
        )
    env = container.get("env") or []
    if isinstance(env, list):
        for item in env:
            if not isinstance(item, dict):
                continue
            vf = item.get("valueFrom") or {}
            if not isinstance(vf, dict):
                continue
            sk = vf.get("secretKeyRef")
            if isinstance(sk, dict):
                sn = sk.get("name", "?")
                key = sk.get("key", "?")
                _add_edge(
                    edges,
                    file=rel,
                    line=line,
                    category="k8s_secret_ref",
                    summary=f"{ctx} env secretKeyRef {sn}/{key}",
                    ref=str(sn),
                )


def _extract_k8s_doc(doc: dict[str, Any], rel: str, edges: list[dict[str, Any]], line: int) -> None:
    kind = doc.get("kind", "?")
    meta = doc.get("metadata") or {}
    name = meta.get("name", "?") if isinstance(meta, dict) else "?"
    ns = meta.get("namespace") if isinstance(meta, dict) else None
    head = f"{kind}/{name}" + (f" ns={ns}" if ns else "")
    _add_edge(edges, file=rel, line=line, category="k8s_resource", summary=head)

    spec = doc.get("spec") or {}
    if not isinstance(spec, dict):
        return
    tpl = spec.get("template")
    if isinstance(tpl, dict):
        ps = tpl.get("spec") or {}
        if isinstance(ps, dict):
            for c in ps.get("containers") or []:
                if isinstance(c, dict):
                    _walk_k8s_container(c, rel, line, edges, head)
            for c in ps.get("initContainers") or []:
                if isinstance(c, dict):
                    _walk_k8s_container(c, rel, line, edges, head + " init")
    # Pod
    if kind == "Pod":
        for c in spec.get("containers") or []:
            if isinstance(c, dict):
                _walk_k8s_container(c, rel, line, edges, "Pod")


def _extract_github_actions(data: Any, rel: str, edges: list[dict[str, Any]]) -> None:
    if not isinstance(data, dict):
        return
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return
    for jn, job in jobs.items():
        if not isinstance(job, dict):
            continue
        runs_on = job.get("runs-on")
        if runs_on:
            _add_edge(
                edges,
                file=rel,
                line=1,
                category="github_job",
                summary=f"job {jn} runs-on {runs_on!r}",
            )
        steps = job.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if uses:
                    _add_edge(
                        edges,
                        file=rel,
                        line=1,
                        category="github_step_uses",
                        summary=f"job {jn} uses {uses}",
                        ref=str(uses),
                    )
                if step.get("env"):
                    _add_edge(
                        edges,
                        file=rel,
                        line=1,
                        category="github_step_env",
                        summary=f"job {jn} step has env keys {list(step['env'].keys()) if isinstance(step['env'], dict) else '?' }",
                    )


def _extract_gitlab_ci(data: Any, rel: str, edges: list[dict[str, Any]]) -> None:
    if not isinstance(data, dict):
        return
    for key, val in data.items():
        if key.startswith(".") or key in ("stages", "variables", "include", "workflow", "default"):
            if key == "variables" and isinstance(val, dict):
                _add_edge(edges, file=rel, line=1, category="gitlab_variables", summary=f"CI variables: {list(val.keys())[:12]}")
            continue
        if isinstance(val, dict):
            _add_edge(edges, file=rel, line=1, category="gitlab_job", summary=f"job {key} defined")


_NGINX_DIRECTIVE = re.compile(
    r"^\s*([a-zA-Z0-9_]+)\s+(.+?)\s*;\s*(?:#.*)?$",
)


def _extract_nginx(text: str, rel: str, edges: list[dict[str, Any]]) -> None:
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line in ("{", "}"):
            continue
        if line.endswith("{"):
            line = line[:-1].strip()
        m = _NGINX_DIRECTIVE.match(line)
        if not m:
            continue
        d = m.group(1).lower()
        rest = m.group(2).strip()
        if d == "listen":
            _add_edge(edges, file=rel, line=i, category="nginx_listen", summary=line, ref=rest)
        elif d == "proxy_pass":
            _add_edge(edges, file=rel, line=i, category="nginx_proxy_pass", summary=line, ref=rest)
        elif d == "fastcgi_pass":
            _add_edge(edges, file=rel, line=i, category="nginx_fastcgi_pass", summary=line, ref=rest)
        elif d == "include":
            _add_edge(edges, file=rel, line=i, category="nginx_include", summary=line, ref=rest)
        elif d == "upstream":
            _add_edge(edges, file=rel, line=i, category="nginx_upstream", summary=line, ref=rest.split()[0] if rest else "")
        elif d == "ssl_certificate":
            _add_edge(edges, file=rel, line=i, category="nginx_ssl_certificate", summary=line, ref=rest)
        elif d in ("auth_basic", "auth_basic_user_file"):
            _add_edge(edges, file=rel, line=i, category="nginx_auth", summary=line)


def _parse_file(path: Path, root: Path, max_bytes: int, edges: list[dict[str, Any]]) -> None:
    rel = _posix_rel(root, path)
    try:
        if path.stat().st_size > max_bytes:
            _log.debug("skip config graph (large file): %s", rel)
            return
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        _log.debug("config graph read failed %s: %s", rel, exc)
        return

    nl = path.name.lower()
    suf = path.suffix.lower()

    if nl == "dockerfile" or nl.startswith("dockerfile.") or nl == "containerfile":
        _extract_dockerfile(text, rel, edges)
        return

    if nl.startswith("docker-compose") and suf in (".yml", ".yaml"):
        try:
            data = yaml.safe_load(text)
            _extract_compose(data, rel, edges)
        except yaml.YAMLError as exc:
            _log.debug("compose yaml error %s: %s", rel, exc)
        return

    rp = [x.lower() for x in path.relative_to(root).parts]
    if len(rp) >= 2 and rp[-2] == "workflows" and ".github" in rp:
        try:
            data = yaml.safe_load(text)
            _extract_github_actions(data, rel, edges)
        except yaml.YAMLError as exc:
            _log.debug("actions yaml error %s: %s", rel, exc)
        return

    pn = path.name.lower()
    if pn in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        try:
            data = yaml.safe_load(text)
            _extract_gitlab_ci(data, rel, edges)
        except yaml.YAMLError as exc:
            _log.debug("gitlab yaml error %s: %s", rel, exc)
        return

    if pn in ("azure-pipelines.yml", "azure-pipelines.yaml"):
        try:
            data = yaml.safe_load(text)
            _extract_github_actions(data, rel, edges)
        except yaml.YAMLError as exc:
            _log.debug("azure pipelines yaml error %s: %s", rel, exc)
        return

    if suf in (".yml", ".yaml"):
        try:
            for doc in yaml.safe_load_all(text):
                if isinstance(doc, dict) and doc.get("apiVersion"):
                    _extract_k8s_doc(doc, rel, edges, 1)
                elif isinstance(doc, dict) and doc.get("services"):
                    _extract_compose(doc, rel, edges)
        except yaml.YAMLError as exc:
            _log.debug("yaml error %s: %s", rel, exc)
        return

    if suf == ".conf" or nl == "nginx.conf":
        _extract_nginx(text, rel, edges)


@dataclass
class ConfigGraphIndex:
    """Deterministic edges from Docker, Compose, CI, K8s, nginx (best-effort)."""

    root: str
    generated_at: str
    edges: list[dict[str, Any]] = field(default_factory=list)

    def to_serializable(self) -> dict[str, Any]:
        return {
            "version": 1,
            "root": self.root,
            "generated_at": self.generated_at,
            "edge_count": len(self.edges),
            "edges": list(self.edges),
        }

    def summarize_for_file(self, relative_path: str) -> str:
        rel = relative_path.replace("\\", "/").strip().lstrip("/")
        rows = [e for e in self.edges if e.get("file") == rel]
        if not rows:
            return ""
        lines = [
            "## Config / deployment graph (deterministic extract; verify in file)",
            f"Edges for `{rel}` ({len(rows)}):",
        ]
        for e in rows[:40]:
            ln = e.get("line", "?")
            cat = e.get("category", "")
            summ = e.get("summary", "")
            ref = e.get("ref")
            extra = f" -> {ref}" if ref else ""
            lines.append(f"- L{ln} [{cat}] {summ}{extra}")
        if len(rows) > 40:
            lines.append(f"- … ({len(rows) - 40} more)")
        return "\n".join(lines)


def build_config_graph(root: Path, files: list[Path], *, max_bytes: int = 2_000_000) -> ConfigGraphIndex:
    root = root.resolve()
    generated_at = datetime.now(timezone.utc).isoformat()
    edges: list[dict[str, Any]] = []
    for fp in files:
        try:
            fp.resolve().relative_to(root)
        except ValueError:
            continue
        _parse_file(fp, root, max_bytes, edges)
    _log.info("config graph: edges=%s files_touched=%s", len(edges), len(files))
    return ConfigGraphIndex(root=str(root), generated_at=generated_at, edges=edges)
