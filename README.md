# cognitivtrust

Turn application needs or existing security policies into repo-level rules that guide AI-generated code and support later security validation.

## What this does

CognitivTrust generates two files that live with your repository:

| File | Purpose |
|------|---------|
| `.ct-policy.yml` | Machine-readable security policy for scanners and validation tools |
| `AGENTS.md` | Plain-English instructions for AI IDEs and coding agents |

Instead of writing security requirements into every prompt, you generate those rules once. The AI gets project-specific security context from the start.

## Install

```bash
pip install cognitivtrust
```

Or install from source:

```bash
git clone https://github.com/cognitivtrust/cognitivtrust.git
cd cognitivtrust
pip install -e ".[dev]"
```

## Setup

Copy `.env.example` to `.env` and add your Groq API key:

```bash
cp .env.example .env
# Edit .env and set GROQ_API_KEY=gsk_your_key_here
```

The tool works without an API key (uses templates and heuristics), but LLM-powered generation produces richer, more contextual rules.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `GROQ_API_KEY` | *(required for LLM)* | Groq API key |
| `CT_LLM_MODEL` | `llama-3.3-70b-versatile` | Groq model to use |
| `CT_LLM_TIMEOUT` | `60` | Request timeout in seconds |

## Usage

### 1. Generate from application description

Describe your application and security requirements in plain English:

```bash
cognitivtrust generate-policy \
  --description "Fintech payment API where admin routes must require authentication, SQL must be parameterized, sensitive data must not be logged, and role-based access control is required"
```

This analyzes your description, detects the application type (fintech), and generates rules appropriate for that domain — including frontend security rules for DOM XSS prevention.

### 2. Generate from existing rule file

If you already have security rules in a YAML or JSON file:

```bash
cognitivtrust generate-policy \
  --rule-file ./my-security-rules.yml
```

The tool parses, normalizes, and converts your rules into CognitivTrust's structured format.

### 3. Specify output directory

```bash
cognitivtrust generate-policy \
  --description "Healthcare patient portal with HIPAA compliance" \
  --output-dir ./security
```

### 4. Name your project

```bash
cognitivtrust generate-policy \
  --description "Internal admin dashboard" \
  --project-name my-admin-app
```

### 5. Help and version

```bash
cognitivtrust --help
cognitivtrust --version
```

## Architecture

### Package Structure

```
cognitivtrust/
├── cli.py                    # CLI entry point (Typer)
├── main.py                   # Orchestrator: wires pipeline together
├── models.py                 # Pydantic data models and enums
├── utils.py                  # File I/O, keyword detection, helpers
│
├── prompts/                  # LLM prompt templates (separated for clarity)
│   ├── analyze.py            # AnalyzePromptBuilder — application analysis
│   ├── refine.py             # RefinePromptBuilder — rule normalization
│   └── business_rules.py     # BusinessRulePromptBuilder — domain-specific rules
│
├── llm/                      # LLM integration classes
│   ├── client.py             # LLMClient — Groq/OpenAI API wrapper
│   ├── analyzer.py           # SecurityAnalyzer — description → rules
│   └── refiner.py            # RuleRefiner — raw rules → normalized rules
│
├── rules/                    # Rule management
│   ├── engine.py             # RuleEngine — template loading, heuristics
│   ├── merger.py             # RuleMerger — deduplication and ID assignment
│   └── frontend.py           # FrontendSecurityRules — DOM XSS, CSP, etc.
│
├── generators/               # Output generators
│   ├── policy.py             # PolicyGenerator — description → NormalizedPolicy
│   └── instructions.py       # InstructionGenerator — policy → AGENTS.md
│
├── parsers/                  # Input parsing
│   ├── parser.py             # PolicyParser — YAML/JSON → raw rule dicts
│   └── normalizer.py         # PolicyNormalizer — raw rules → NormalizedPolicy
│
└── templates/                # Security rule templates (YAML)
    ├── base.yml              # Universal rules (every project)
    ├── frontend.yml          # Frontend security (DOM XSS, CSP, etc.)
    ├── fintech.yml           # PCI-DSS aligned rules
    ├── healthcare.yml        # HIPAA aligned rules
    ├── ecommerce.yml         # E-commerce security
    └── internal_admin.yml    # Admin/back-office security
```

### Design Principles

- **Class-based components**: Each responsibility is encapsulated in a class with clear interfaces
- **Separated prompts**: LLM prompts live in dedicated files, making them easy to audit and iterate
- **Rule-based + LLM hybrid**: Template rules provide a deterministic baseline; LLM augments with business-aware, context-specific rules
- **Backward compatible**: Legacy function imports still work via wrapper modules

## Frontend Security — DOM XSS Prevention

CognitivTrust includes comprehensive frontend security rules because **DOM XSS is the #1 client-side vulnerability** found in virtually every web application codebase.

### What's Covered

| Vulnerability Class | CWE | Coverage |
|---------------------|-----|----------|
| DOM XSS (innerHTML, document.write, eval) | CWE-79 | Critical rules in every policy |
| Content Security Policy | CWE-693 | CSP header requirements |
| Insecure Client-Side Storage | CWE-922 | localStorage/sessionStorage rules |
| PostMessage Origin Validation | CWE-346 | Origin checking requirements |
| Open Redirect | CWE-601 | URL validation rules |
| Prototype Pollution | CWE-1321 | Object merge restrictions |
| Clickjacking | CWE-1021 | Frame protection headers |

### Framework-Specific Rules

The `FrontendSecurityRules` class provides framework-specific guidance:

| Framework | Key Rule | Dangerous API |
|-----------|----------|---------------|
| **React** | Ban `dangerouslySetInnerHTML` without DOMPurify | `dangerouslySetInnerHTML` |
| **Angular** | Never bypass DomSanitizer without sanitization | `bypassSecurityTrustHtml` |
| **Vue** | Avoid `v-html` with user input | `v-html` directive |

### Generated AGENTS.md Frontend Section

Every generated `AGENTS.md` includes a dedicated **Frontend Security** section with:

- Severity-ranked DOM XSS prevention rules
- A quick-reference table of dangerous vs. safe frontend APIs
- Framework-specific guidance for React, Angular, and Vue

```markdown
## Frontend Security — DOM XSS & Client-Side Protections

### Critical — Must Fix Immediately
- **Prevent DOM XSS via dangerous sink APIs**: NEVER assign user-controlled
  strings to innerHTML, outerHTML, or pass them to document.write(), eval()...

### Quick Reference — Dangerous vs. Safe Frontend APIs

| Dangerous (NEVER use with user data) | Safe Alternative |
|--------------------------------------|-----------------|
| `innerHTML`                          | `textContent` / `innerText` |
| `document.write()`                   | DOM API (`appendChild`) |
| `eval()` / `new Function()`         | `JSON.parse()` for data |
| `dangerouslySetInnerHTML` (React)    | JSX auto-escaping |
```

## Business Rule Generation

When an LLM is available, CognitivTrust performs a **two-pass analysis**:

1. **Primary Analysis**: Extract explicit and implied security requirements from the description
2. **Business Rule Augmentation**: Generate domain-specific rules based on the application type's threat landscape

This means a "fintech payment API" automatically gets rules for:
- Transaction tampering prevention
- Race condition detection in concurrent payments
- Payment widget postMessage validation
- Client-side price trust prevention

Each business rule includes a `business_impact` field explaining the real-world consequence of violation.

## Rule Categories

| Category | Prefix | Description |
|----------|--------|-------------|
| `authentication` | CT-AUTH | Login, MFA, credential management |
| `authorization` | CT-AUTHZ | RBAC, permissions, access control |
| `data_protection` | CT-DATA | PII, GDPR, data handling |
| `input_validation` | CT-INPUT | SQL injection, server-side validation |
| `logging` | CT-LOG | Audit trails, log hygiene |
| `encryption` | CT-ENC | TLS, encryption at rest |
| `api_security` | CT-API | Rate limiting, CORS, CSRF |
| `error_handling` | CT-ERR | Safe error messages |
| `session_management` | CT-SESS | Cookies, timeouts, fixation |
| `configuration` | CT-CFG | Dependencies, env vars |
| `frontend_security` | CT-FE | DOM XSS, CSP, client-side protections |

## How it works

### Two input modes, one internal model

Both input modes (description and rule file) produce the same internal `NormalizedPolicy` model. This means the downstream output is always consistent regardless of how rules were provided.

```
Description ──→ SecurityAnalyzer ──→ BusinessRulePrompt ──→ NormalizedPolicy ──→ .ct-policy.yml
                  + RuleEngine     ╲   + RuleMerger      ↗                   ╲──→ AGENTS.md
                  + Templates       ╲──────────────────╱

Rule file ────→ PolicyParser ──→ RuleRefiner ──→ PolicyNormalizer ──→ (same outputs)
```

### Application-aware templates

CognitivTrust ships with security rule templates tuned for common application types:

- **Fintech** — PCI-DSS aligned rules for payment systems + payment widget XSS prevention
- **Healthcare** — HIPAA aligned rules for patient data + clinical note rendering safety
- **E-commerce** — Payment protection, CSRF, session security + product review XSS prevention
- **Internal admin** — RBAC, audit trails, privilege escalation prevention + admin dashboard XSS
- **Frontend** — DOM XSS, CSP, Trusted Types, postMessage, prototype pollution, clickjacking
- **Base** — Universal rules that apply to every project (including core frontend security)

### LLM enrichment

When a Groq API key is configured, the tool sends your description to an LLM for intelligent analysis: app type detection, requirement extraction, business rule generation, and contextual guidance with vulnerability classifications. Without the API key, it falls back to deterministic keyword matching and template rules.

### Repo-level security context

The generated files (`.ct-policy.yml` and `AGENTS.md`) live in your repository. This gives every AI tool working on the project — Cursor, Copilot, Codex, or any agent — the security context it needs from the start, without repeating requirements in every prompt.

## Input rule file format

CognitivTrust accepts flexible input formats. Structured:

```yaml
rules:
  - title: Require authentication
    description: All endpoints must require auth
    category: authentication
    severity: critical
```

Or freeform:

```yaml
authentication:
  - All routes require login
  - MFA for admin users

data_protection:
  - Encrypt data at rest
  - Never store plaintext passwords
```

## Application types

| Type | Detected from keywords |
|------|----------------------|
| `fintech` | fintech, payment, banking, transaction, PCI |
| `healthcare` | healthcare, patient, HIPAA, clinical, PHI |
| `ecommerce` | ecommerce, shop, cart, checkout, catalog |
| `internal_admin` | admin, dashboard, internal tool, back office |
| `general` | (default when no specific type is detected) |

## Development

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run a specific test
pytest tests/test_models.py -v

# Run frontend security tests
pytest tests/test_frontend_rules.py -v

# Run prompt tests
pytest tests/test_prompts.py -v
```

## Future roadmap

- **Policy validation on generated code** — scan code against `.ct-policy.yml` rules
- **Changed-file compliance checks** — validate only modified files in a PR
- **PR review integration** — automated security comments on pull requests
- **Custom template support** — user-defined rule templates
- **Multi-language rule generation** — framework-specific guidance (Django, Express, Spring)
- **Trusted Types enforcement** — automated CSP Trusted Types policy generation

## License

Apache License 2.0 — see [LICENSE](LICENSE).
