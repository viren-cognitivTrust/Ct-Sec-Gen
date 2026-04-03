# ct-secure-gen

Open-source security engine: LLM-assisted attack-path findings over your source tree, with Tree-sitter outlines to ground line references (Python, JavaScript, TypeScript). The system prompt is **methodology-heavy** (broad sink/entry coverage, uncertainty via `confidence` / `exploitable` instead of skipping plausible issues). Each finding includes **`prompt_version`** when produced by the analyzer.

For **Python** files, the tool builds **local intraprocedural taint hints** (`ast`). For **JavaScript / TypeScript / TSX**, it builds similar hints with **Tree-sitter**. JSON findings may include **`dataflow`**: `python_local_ast` or `js_ts_tree_sitter_local`.

**Static graphs (every scan):** Before any LLM calls, the engine indexes **imports**, **symbols**, and **call edges** under the scan root (best effort) and writes JSON under **`<scan_root>/.ctsg/`** by default (`import_graph.json`, `call_graph.json`, `symbols.json`, `graph_snapshot.json`, **`config_graph.json`** for Docker/Compose/CI/K8s/nginx edges). Override with **`CTSG_GRAPH_DIR`**. Use **`CTSG_LOG_LEVEL=DEBUG`** for verbose graph/dataflow logs on stderr. Discovery includes **nginx** and **K8s/Helm-style YAML** under common path segments; see **`docs/SCAN_PHASES.md`**.

**Rule-based layer (additive):** Built-in pattern checks (secrets, PEM blocks, common tokens, webhooks, etc.) run on every scan; optional **[Gitleaks](https://github.com/gitleaks/gitleaks)** runs when `gitleaks` is on your PATH. Rule findings are **merged** with LLM output; the LLM still runs when configured and receives per-file **rule hints** in the prompt. Set **`CTSG_RULES_ENABLED=0`** to disable. See **`.env.example`**.

After each scan, findings get **`attack_path_validation`** (file/line sanity checks). See **[docs/SCAN_PHASES.md](docs/SCAN_PHASES.md)** for phases 0–4, **agent mode**, and rules.

**Status:** early development — behavior and schema will evolve.

## Requirements

- Python **3.11+**
- Optional: **OpenAI**, **Groq** (OpenAI-compatible API), or **Hugging Face Inference** credentials in `.env` (see below)

## Install (from this repo)

```bash
cd ct-open-source
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux / macOS

pip install -e ".[dev]"
```

## Configure LLM (`.env`)

Copy `.env.example` to `.env` in the project you scan (or your cwd). Profiles are numbered; pick the active index with `CTSG_LLM_ACTIVE`.

| Provider | `CTSG_LLM_<n>_PROVIDER` | Notes |
|----------|-------------------------|--------|
| **OpenAI** | `openai` | Optional `CTSG_LLM_<n>_BASE_URL` for Azure or compatible gateways |
| **Groq** | `groq` | If `BASE_URL` is omitted, `https://api.groq.com/openai/v1` is used |
| **Hugging Face** | `huggingface` | Uses `huggingface_hub.InferenceClient` + `chat_completion`; optional `BASE_URL` for dedicated endpoints |

Optional env vars:

- `CTSG_LLM_TIMEOUT` — seconds (default `120`)
- `CTSG_LLM_MAX_FILES` — max source files to send to the LLM per scan (default `100`; set `0` for no limit)
- `CTSG_LLM_MAX_FILE_CHARS` — truncate large files (default `120000`)
- **Agent mode (OpenAI / Groq):** `CTSG_AGENT_MODE=1` — multi-turn tool loop per file (`CTSG_AGENT_MAX_TURNS`, `CTSG_AGENT_MAX_SNIPPET_LINES`, `CTSG_AGENT_MAX_TOOL_RESPONSE_CHARS`; see **SCAN_PHASES.md**). Findings include **`analysis_mode`**: `agent` or `single_shot`.
- `CTSG_LOG_LEVEL` — `DEBUG`, `INFO` (default), `WARNING`, `ERROR`, `CRITICAL` — progress and LLM diagnostics go to **stderr**, so **`--json` stays clean on stdout**. At **INFO**, each completed LLM call logs **`prompt_tokens`** (and completion/total when the provider returns them); if the API omits usage, the log says **`prompt_tokens=(not reported by provider)`**. Agent mode adds **`llm.agent`** / **`llm.agent_tools`** log lines.

Environment loading order: `.env` in the current working directory, then `<scan_root>/.env` (without overriding already-set variables).

If no valid active profile is configured, `scan` still lists discovered files and returns **warnings** instead of calling a model.

## Run

```bash
ct-secure-gen scan .
ct-secure-gen scan D:\path\to\project
# Shallow-clone a remote repo (requires `git` on PATH), then scan the clone:
ct-secure-gen scan https://github.com/org/repo
ct-secure-gen scan https://github.com/org/repo --branch main
```

Private GitHub HTTPS URLs can use `GITHUB_TOKEN` or `CTSG_GITHUB_TOKEN` in `.env` (see `.env.example`).

JSON on **stdout** (includes `findings`, `warnings`, and **`graph_artifacts`** paths):

```bash
ct-secure-gen scan . --json
```

Write the **same JSON** to a file (creates parent folders if needed). Stdout stays the **human-readable** summary unless you also pass `--json`:

```bash
ct-secure-gen scan . -o report/scan.json
ct-secure-gen scan . --json -o report/scan.json
```

**Note:** With an active profile, **single-shot** mode performs **one LLM completion per scanned file** (subject to `CTSG_LLM_MAX_FILES`). **Agent** mode (`CTSG_AGENT_MODE=1`) performs **several completions per file** (tool turns + optional final nudge). Mind cost and rate limits.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
