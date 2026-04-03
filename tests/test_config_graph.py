from __future__ import annotations

from pathlib import Path

from ct_secure_gen.graph.config_graph import build_config_graph


def test_config_graph_compose_and_nginx(tmp_path: Path) -> None:
    root = tmp_path
    (root / "deploy").mkdir()
    compose = root / "docker-compose.yml"
    compose.write_text(
        "services:\n  api:\n    image: nginx:alpine\n    build: ./api\n    env_file: .env\n",
        encoding="utf-8",
    )
    ngx = root / "nginx.conf"
    ngx.write_text(
        "server {\n  listen 443 ssl;\n  location / {\n    proxy_pass http://api:8080;\n  }\n}\n",
        encoding="utf-8",
    )
    files = [compose, ngx]
    idx = build_config_graph(root, files)
    cats = {e["category"] for e in idx.edges}
    assert "compose_service_image" in cats
    assert "compose_service_build" in cats
    assert "nginx_listen" in cats
    assert "nginx_proxy_pass" in cats
    summary = idx.summarize_for_file("docker-compose.yml")
    assert "service api" in summary


def test_config_graph_dockerfile_from(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.12-slim\nCOPY . /app\n", encoding="utf-8")
    idx = build_config_graph(tmp_path, [df])
    assert any(e["category"] == "dockerfile_from" for e in idx.edges)
