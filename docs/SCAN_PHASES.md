# What the scanner does now (Phases 0–4 + optional agent mode)

This document explains, in plain language, what **ct-secure-gen** does when you run `ct-secure-gen scan <folder>`. It matches the phased work we planned: static graphs, richer prompts, dataflow hints, and automatic checking of attack-path steps. It also describes **optional agent mode**: a multi-turn tool loop instead of a single huge prompt per file.

---

## Big picture

1. **Find scan files** under your project folder: Python / JavaScript / TypeScript / TSX **plus** Dockerfiles, compose files, and common CI workflows (`.github/workflows`, GitLab CI, Azure Pipelines, Jenkinsfile).
2. **Build a static “map” of the repo** (Phase A): imports, top-level symbols, and simple call relationships (for code languages the indexer understands). This map is saved to disk so you can open it in an editor or diff it between runs. **Config graph:** a separate **`config_graph.json`** captures deterministic edges from Dockerfiles, Compose, GitHub Actions / GitLab CI / Azure Pipelines YAML, Kubernetes-style manifests (paths containing segments like `deploy`, `k8s`, `helm`, `charts`, …), and **nginx** (`nginx.conf`, `conf.d/*.conf`, `sites-enabled` / `sites-available` `*.conf`).
3. **Rule-based pass (additive):** deterministic checks (built-in patterns for secrets/credentials and optional **Gitleaks** when installed) run over the same file set. Rule findings are **merged** with LLM findings (duplicates on the same file/line from the LLM are dropped). Per-file **rule hints** are injected into the LLM prompt / agent seed so the model can add attack-path context. **Rules do not replace the LLM** when a profile is configured.
4. **For each file** (when an LLM profile is configured), the model is invoked in one of two ways:
   - **Single-shot (default):** one request per file with a prompt that includes the file with line numbers, a syntax outline, **optional local taint/sink hints** (Python and JS/TS), and **cross-file hints** from the map (imports, resolved calls, short excerpts from neighbor files, and a short interprocedural call list).
   - **Agent mode (`CTSG_AGENT_MODE=1`, OpenAI or Groq only):** a **tool-calling loop** per file. The model calls local tools (call graph, imports, symbols, outline, dataflow hints, `read_file_snippet`) and finishes with a JSON-only message of findings. See **[Agent mode](#agent-mode-optional)** below.
5. **After the scan**: check each finding’s `attack_path` for obvious mistakes (wrong file, line out of range) and attach a small `attack_path_validation` block to each finding (rules + LLM).

In **single-shot** mode there is **one** main LLM completion per file. In **agent** mode there are **several** completions per file (one per turn, plus optionally one extra “nudge” JSON-only call if the tool budget is hit), so cost and latency scale with turns.

---

## Phase 0 — Attack path sanity check (programmatic “critic”)

**What we do**

- For each finding that has an `attack_path` list, we check:
  - the `file` path looks like it lives under the scan root,
  - the file exists,
  - the `line` number is between `1` and the number of lines in that file (using our index when possible).

**What you see**

- Each finding may include `attack_path_validation` with `status` `ok`, `issues`, or `no_steps`.
- If there are problems, `issues` lists things like `line_out_of_range` or `file_not_found`.

**Logging**

- Logger name `validate.path` (use `CTSG_LOG_LEVEL=DEBUG` for more detail).

---

## Phase 1 — Cross-file awareness (imports + related file text)

**What we do**

- From each file we extract **import edges** (Python `import` / `from`, JS/TS `import` / `require` where we can see a string path).
- We **try to resolve** those to real files under your scan root (best effort; dynamic imports and path aliases are skipped or marked unresolved).
- We add to the LLM prompt:
  - a **“graph context”** section listing resolved imports from *this* file,
  - **excerpts** from a few resolved neighbor files (length capped by environment variables).

**Artifacts**

- Saved in JSON under `<scan_root>/<CTSG_GRAPH_DIR>/` (default **`.ctsg/`**):
  - `import_graph.json` — list of import edges.

**Logging**

- `graph.index`, `graph.context`, `graph.persist`.

---

## Phase 2 — Call graph (who calls what, best effort)

**What we do**

- We collect **symbols** (functions, classes, methods) per file.
- We find **call sites** and try to link them to:
  - a name defined in the **same file**, or
  - a name brought in by an **import** we resolved.

**What you see in the prompt**

- “Static call hints”: e.g. “line 42 calls `helper` → `util.py` (line …)” when resolution succeeds.

**Artifacts**

- `call_graph.json` — call edges with `resolution` (`same_file`, `import_binding`, `unresolved`, etc.).
- `symbols.json` — symbol table for debugging.

**Limits**

- Member calls like `obj.method()` only record `method` as the callee name; full object typing is **not** modeled. Unresolved calls are normal.

---

## Phase 3 — Dataflow hints (local) + light interprocedural text

**Python**

- Same idea as before: **intraprocedural** taint-style hints using `ast` (parameters, simple sinks like `eval`, `subprocess`, `requests`, etc.).
- We also index **all** function bodies in the file (including nested functions) and support `*args` / `**kwargs` as parameter sources.
- Extra sinks: `__import__`, `importlib.import_module`.

**JavaScript / TypeScript / TSX**

- New **Tree-sitter** walk: similar **intraprocedural** hints for `eval`, `Function`, `fetch`, common `axios`-style patterns, `child_process`-style names, `fs` methods, `dangerouslySetInnerHTML`, `innerHTML`, etc.

**Interprocedural (light)**

- We do **not** run a full cross-file data-flow engine.
- We add a short section listing **cross-file calls** from this file (from the call graph): “if you pass user data into these callees, think about the callee file too.”

**Logging**

- `dataflow.js_ts`, `graph.context`.

---

## Phase 4 — Two-stage *data* pipeline

**What “two-stage” means here**

- **Stage A (once per scan):** build the repo index and **write graph JSON** files.
- **Stage B (per file):** either **single-shot** — assemble one large user prompt using that index (graph + neighbors + interprocedural text + dataflow) — or **agent** — seed the model with the primary file path and language; the model pulls graph/outline/snippets **via tools** using the same index and scan root.

We did **not** add a second LLM “judge” pass by default (to control cost). The **programmatic critic** in Phase 0 is the automatic follow-up on each finding. Agent mode may add one **final JSON-only** completion without tools if the model keeps requesting tools past `CTSG_AGENT_MAX_TURNS` (not a separate “judge,” just a completion cap).

---

## Agent mode (optional)

**When it runs**

- Set **`CTSG_AGENT_MODE=1`** in `.env` (or the environment).
- The active profile must be **`openai`** or **`groq`** (OpenAI-compatible chat completions with `tools`). If agent mode is on but the profile is **Hugging Face**, the tool **logs a warning** and falls back to **single-shot** (HF path has no tool loop in this codebase).

**What the model can do**

- Tools are implemented locally; each tool returns JSON (truncated if very large). Names include: `get_call_graph_for_file`, `get_imports_for_file`, `list_symbols_for_file`, `get_outline_for_file`, `get_dataflow_hints_for_file`, `read_file_snippet`. Paths in tool arguments must be **relative to the scan root** (no `..`).
- Without a built repo index, graph/symbol tools return empty or error payloads; **reading snippets and outlines** still works for files under the root.

**Logging**

- **`llm.agent`** — turn number, assistant text preview, tool names, tool result sizes, stop reason.
- **`llm.agent_tools`** — debug detail for tool execution.
- Use **`CTSG_LOG_LEVEL=DEBUG`** for full tool argument snippets in logs.

**Environment variables**

| Variable | Default | Role |
|----------|---------|------|
| `CTSG_AGENT_MODE` | `0` | `1` enables agent loop for OpenAI/Groq |
| `CTSG_AGENT_MAX_TURNS` | `12` | Max **model** turns in the tool loop before a JSON-only nudge |
| `CTSG_AGENT_MAX_SNIPPET_LINES` | `200` | Max lines per `read_file_snippet` request |
| `CTSG_AGENT_MAX_TOOL_RESPONSE_CHARS` | `24000` | Max characters returned to the model per tool result (truncation suffix if exceeded) |

**Findings metadata**

- Agent-produced findings include **`analysis_mode`: `"agent"`** and **`prompt_version`** from the agent system prompt revision (`AGENT_PROMPT_VERSION` in `ct_secure_gen/llm/prompts.py`).
- Single-shot findings include **`analysis_mode`: `"single_shot"`** and the main **`PROMPT_VERSION`**.

---

## Where files are written

| File | Contents |
|------|-----------|
| `.ctsg/import_graph.json` | Import edges |
| `.ctsg/call_graph.json` | Call edges |
| `.ctsg/symbols.json` | Symbol definitions |
| `.ctsg/graph_snapshot.json` | Full snapshot (imports + calls + symbols + metadata) |
| `.ctsg/config_graph.json` | Docker / Compose / CI / K8s / nginx deterministic edges |

Override directory with **`CTSG_GRAPH_DIR`** (relative to scan root).

---

## Environment variables (summary)

| Variable | Role |
|----------|------|
| `CTSG_GRAPH_DIR` | Folder under scan root for JSON (default `.ctsg`) |
| `CTSG_GRAPH_MAX_IMPORT_SNIPPETS` | How many resolved imports to list in the prompt |
| `CTSG_GRAPH_MAX_NEIGHBOR_FILES` | Max neighbor files to paste excerpts from |
| `CTSG_GRAPH_MAX_NEIGHBOR_CHARS` | Max characters per neighbor excerpt |
| `CTSG_GRAPH_MAX_CALL_HINTS` | Max resolved call lines listed |
| `CTSG_GRAPH_MAX_INTERPROC_ROWS` | Max rows in the interprocedural call list |
| `CTSG_LOG_LEVEL` | `DEBUG` shows detailed graph/dataflow logs on stderr |
| `CTSG_AGENT_MODE` | `0` / `1` — agent tool loop (OpenAI/Groq only); see [Agent mode](#agent-mode-optional) |
| `CTSG_AGENT_MAX_TURNS` | Cap on tool-loop turns (default `12`) |
| `CTSG_AGENT_MAX_SNIPPET_LINES` | Max lines per snippet read in agent mode |
| `CTSG_AGENT_MAX_TOOL_RESPONSE_CHARS` | Max chars per tool response to the model |
| `CTSG_RULES_ENABLED` | `1` / `0` — built-in + optional gitleaks rules (default `1`) |
| `CTSG_RULES_MAX_FILE_BYTES` | Skip rule scan for files larger than this (default `2000000`) |
| `CTSG_GITLEAKS_ENABLE` | `1` / `0` — run `gitleaks` when on PATH (default `1`) |
| `CTSG_CONFIG_GRAPH_ENABLED` | `1` / `0` — build Docker/CI/K8s/nginx edge extract (default `1`) |
| `CTSG_CONFIG_GRAPH_MAX_FILE_BYTES` | Max bytes per file for config parsing (default `2000000`) |

---

## What is *not* done yet

- **No** whole-program, sound cross-file DFG or points-to analysis.
- **No** PDF/HTML report export (deferred).
- **No** second LLM “critic” pass (only rule-based path validation).
- **Import/call resolution** will miss dynamic `import()`, computed paths, many `path` aliases, and most of `node_modules`.

---

## Prompt version

Findings from the LLM path include **`prompt_version`** (incremented when system instructions change materially). **`PROMPT_VERSION`** applies to single-shot mode; **`AGENT_PROMPT_VERSION`** applies when **`analysis_mode`** is **`agent`**. Both are defined in `ct_secure_gen/llm/prompts.py`.
