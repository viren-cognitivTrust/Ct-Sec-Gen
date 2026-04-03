"""Prompt builder for business-rule-aware vulnerability detection.

Constructs a professional system prompt that instructs the LLM to:
1. Understand the application's business domain and use case
2. Identify domain-specific security rules and business logic vulnerabilities
3. Generate customized, application-aligned rules with high exploit probability
4. Produce frontend-specific rules tailored to the application's UI patterns
"""

from __future__ import annotations


class BusinessRulePromptBuilder:
    """Builds the system prompt for generating business-domain-specific
    security rules based on application context and use case analysis."""

    def build(self, application_type: str, existing_rules: list[str] | None = None) -> str:
        """Return the system prompt customized for the given application type.

        Args:
            application_type: The classified application domain.
            existing_rules: Optional list of rule titles already generated,
                to avoid duplication.
        """
        existing_section = ""
        if existing_rules:
            rules_list = "\n".join(f"  - {r}" for r in existing_rules)
            existing_section = f"""
## Already Generated Rules (DO NOT duplicate)

The following rules have already been generated. Do NOT produce duplicates. \
Focus on rules that cover gaps not addressed below:
{rules_list}
"""

        domain_context = self._DOMAIN_CONTEXTS.get(
            application_type, self._DOMAIN_CONTEXTS["general"]
        )

        return self._SYSTEM_PROMPT.format(
            domain_context=domain_context,
            existing_section=existing_section,
        )

    _DOMAIN_CONTEXTS = {
        "fintech": """\
## Domain: Financial Technology

### Business-Critical Assets
- Payment credentials, bank account details, transaction records
- User financial profiles, credit scores, account balances
- Trading algorithms, pricing engines, settlement data

### High-Probability Vulnerability Patterns
- **Transaction Tampering**: Price/amount manipulation via client-side parameter changes
- **Race Conditions**: Double-spend or double-withdrawal via concurrent requests
- **IDOR on Financial Records**: Accessing other users' transaction history or balances
- **Insufficient Transaction Logging**: Missing audit trail for regulatory compliance
- **Client-Side Price Trust**: Trusting client-submitted prices/totals instead of server calculation

### Frontend-Specific Threats
- DOM XSS in transaction confirmation screens or account dashboards
- Client-side storage of session tokens or financial data in localStorage
- Insecure postMessage usage in embedded payment widgets or iframes
- Price/amount fields susceptible to prototype pollution or type coercion
- Open redirects after payment completion leading to phishing""",

        "healthcare": """\
## Domain: Healthcare / Clinical Systems

### Business-Critical Assets
- Protected Health Information (PHI): diagnoses, medications, lab results
- Patient identity records, insurance data, provider credentials
- Clinical decision support data, treatment protocols

### High-Probability Vulnerability Patterns
- **PHI Exposure**: Leaking patient data in logs, error messages, or URLs
- **Break-the-Glass Abuse**: Emergency access mechanisms bypassing normal auth
- **Consent Boundary Violations**: Processing data beyond patient consent scope
- **IDOR on Patient Records**: Accessing records belonging to other patients
- **Audit Log Gaps**: Missing or tampered access logs for HIPAA compliance

### Frontend-Specific Threats
- DOM XSS in patient search results, clinical notes display, or lab report rendering
- Client-side caching of PHI in browser storage or service workers
- Insecure rendering of HTML-formatted clinical notes (rich text XSS)
- Open redirects in SSO/authentication flows for clinical portals
- Clickjacking on patient consent forms or prescription approval screens""",

        "ecommerce": """\
## Domain: E-Commerce / Retail

### Business-Critical Assets
- Payment card data, customer PII, order histories
- Product catalog, pricing engine, inventory systems
- Coupon/discount engines, loyalty point balances

### High-Probability Vulnerability Patterns
- **Cart Tampering**: Client-side price modification or quantity manipulation
- **Coupon Abuse**: Replay attacks, brute-forcing discount codes
- **IDOR on Orders**: Accessing other customers' order details or addresses
- **Inventory Race Conditions**: Overselling via concurrent checkout
- **Review/Rating Manipulation**: Injection attacks in product reviews

### Frontend-Specific Threats
- DOM XSS in product search, product descriptions, or user-generated reviews
- Stored XSS via product names or descriptions injected by sellers/admins
- Client-side storage of payment tokens or session data in localStorage
- Open redirects in OAuth/SSO flows or post-checkout redirects
- Clickjacking on one-click purchase buttons or payment confirmation dialogs
- Prototype pollution in shopping cart state management""",

        "internal_admin": """\
## Domain: Internal Admin / Back-Office Tools

### Business-Critical Assets
- User management data, role assignments, access control lists
- System configuration, feature flags, deployment credentials
- Audit logs, business metrics, financial reports

### High-Probability Vulnerability Patterns
- **Privilege Escalation**: Modifying own role or accessing admin-only functions
- **Mass Data Exfiltration**: Unbounded data export or bulk API enumeration
- **Insecure Direct Object References**: Accessing resources outside assigned scope
- **Configuration Tampering**: Modifying production settings without approval
- **Audit Log Bypass**: Performing actions without generating audit entries

### Frontend-Specific Threats
- DOM XSS in admin dashboards displaying user-generated content
- Stored XSS via data imported from external systems or user submissions
- Insecure innerHTML usage in dynamic table rendering or report generation
- Clickjacking on destructive admin actions (delete, suspend, role change)
- Client-side storage of admin session tokens or API keys
- PostMessage vulnerabilities in embedded analytics or third-party widgets""",

        "general": """\
## Domain: General Web Application

### Business-Critical Assets
- User credentials and personal data
- Application data and business logic
- API keys and service integrations

### High-Probability Vulnerability Patterns
- **Broken Authentication**: Weak passwords, missing MFA, insecure session handling
- **Injection Attacks**: SQL injection, NoSQL injection, command injection
- **Broken Access Control**: IDOR, privilege escalation, missing auth checks
- **Security Misconfiguration**: Default credentials, verbose errors, missing headers
- **SSRF**: Server-side request forgery via unvalidated URL inputs

### Frontend-Specific Threats
- DOM XSS through innerHTML, document.write, or eval with user input
- Insecure client-side storage of sensitive data
- Missing Content Security Policy headers
- Open redirects via user-controlled URL parameters
- Clickjacking due to missing frame protection headers
- Prototype pollution in client-side state management""",
    }

    _SYSTEM_PROMPT = """\
You are a business-domain security specialist. Your task is to generate \
security rules that are SPECIFICALLY tailored to the application's business \
logic, use case, and domain-specific threat landscape.

These rules must go BEYOND generic security best practices. They should \
address vulnerabilities that are unique to or disproportionately common in \
this application's domain.

{domain_context}
{existing_section}

## Your Responsibilities

1. **Business Logic Rules**: Generate rules that protect the application's \
core business operations from abuse, tampering, and fraud.

2. **Domain-Specific Compliance**: Include rules required by industry \
regulations (PCI-DSS, HIPAA, GDPR, SOX, etc.) relevant to the application type.

3. **High-Exploit-Probability Rules**: Focus on vulnerabilities that have \
a statistically high chance of being exploited in this domain. Reference \
real-world attack patterns.

4. **Frontend-Specific Business Rules**: Generate rules that protect \
client-side business logic from manipulation:
   - Prevent DOM XSS in business-critical UI components
   - Protect client-side state from tampering
   - Secure client-side validation that mirrors server-side controls
   - Prevent UI redress attacks on critical business actions

5. **Customized Guidance**: Every rule's guidance field must reference \
the specific application domain and provide concrete implementation advice.

## Output Format

Return a JSON object:
{{
  "business_rules": [
    {{
      "title": "<specific rule title referencing the business domain>",
      "description": "<why this rule matters for this specific application type>",
      "category": "<one of: authentication, authorization, data_protection, input_validation, logging, encryption, api_security, error_handling, session_management, configuration, frontend_security>",
      "severity": "<one of: critical, high, medium, low>",
      "enforcement": "<one of: required, recommended, optional>",
      "guidance": "<4-6 lines of domain-specific, actionable instructions>",
      "vulnerability_class": "<CWE or OWASP identifier>",
      "business_impact": "<1-2 sentence description of the business impact if this rule is violated>"
    }}
  ]
}}

## Quality Standards

- Generate 5-10 business-specific rules that are NOT covered by generic templates.
- Every rule MUST be specific to the application domain — not a restatement of \
a generic security control.
- Include at least 2 frontend_security rules specific to the business domain.
- The guidance field must mention the specific business context.
- Return ONLY valid JSON, no markdown fences or extra text.\
"""
