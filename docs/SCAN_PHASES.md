# What the scanner does now (Phases 0–4)

This document explains, in plain language, what **ct-secure-gen** does when you run `ct-secure-gen scan <folder>`. It matches the phased work we planned: static graphs, richer prompts, dataflow hints, and automatic checking of attack-path steps.

---

## Big picture

1. **Find all source files** (Python, JavaScript, TypeScript, TSX) under your project folder.
2. **Build a static “map” of the repo** (Phase A): imports, top-level symbols, and simple call relationships. This map is saved to disk so you can open it in an editor or diff it between runs.
3. **For each file** (when an LLM profile is configured): send the model a prompt that includes:
   - the file with line numbers,
   - a syntax outline,
   - **optional local taint/sink hints** (Python and JS/TS),
   - **cross-file hints** from the map (imports, resolved calls, short excerpts from imported files, and a short “interprocedural” note listing cross-file calls).
4. **After the model answers**: check each finding’s `attack_path` for obvious mistakes (wrong file, line out of range) and attach a small `attack_path_validation` block to each finding.

There is still **one main LLM call per file**; the “phases” are about **preparing better context** and **checking the output**, not about running dozens of model calls per file.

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

## Phase 4 — Two-stage *data* pipeline (still one LLM call per file)

**What “two-stage” means here**

- **Stage A (once per scan):** build the repo index and **write graph JSON** files.
- **Stage B (per file):** assemble the prompt using that index (graph + neighbors + interprocedural text + dataflow).

We did **not** add a second LLM “judge” pass by default (to control cost). The **programmatic critic** in Phase 0 is the automatic follow-up on each finding.

---

## Where files are written

| File | Contents |
|------|-----------|
| `.ctsg/import_graph.json` | Import edges |
| `.ctsg/call_graph.json` | Call edges |
| `.ctsg/symbols.json` | Symbol definitions |
| `.ctsg/graph_snapshot.json` | Full snapshot (imports + calls + symbols + metadata) |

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

---

## What is *not* done yet

- **No** whole-program, sound cross-file DFG or points-to analysis.
- **No** PDF/HTML report export (deferred).
- **No** second LLM “critic” pass (only rule-based path validation).
- **Import/call resolution** will miss dynamic `import()`, computed paths, many `path` aliases, and most of `node_modules`.

---

## Prompt version

Findings from the LLM path include `prompt_version` (incremented when system instructions change materially). Current value is defined in `ct_secure_gen/llm/prompts.py`.
