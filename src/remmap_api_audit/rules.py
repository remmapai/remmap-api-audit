"""Rule catalog and Finding model for remmap-api-audit (OWASP API Top 10 2023 + AI Agent Usability)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # "error" | "warning" | "info"
    category: str  # "auth-transport" | "data-injection" | "operational" | "agent-usability"
    owasp: str
    cwe: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "owasp": self.owasp,
            "cwe": self.cwe,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    target: str
    line: int
    pointer: str
    owasp: str
    cwe: str
    remediation: str
    fix_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "target": self.target,
            "line": self.line,
            "pointer": self.pointer,
            "owasp": self.owasp,
            "cwe": self.cwe,
            "remediation": self.remediation,
        }
        if self.fix_snippet:
            d["fix_snippet"] = self.fix_snippet
        return d


_RULE_LIST: list[Rule] = [
    # --- Auth & Transport ---
    Rule(
        id="API001",
        title="Missing authentication requirement on operation",
        severity="error",
        category="auth-transport",
        owasp="API2:2023 Broken Authentication",
        cwe="CWE-306",
        description="Neither a top-level 'security' requirement nor an operation-level 'security' requirement is defined for this endpoint.",
        remediation="Define a top-level 'security' array referencing a scheme in 'components.securitySchemes', or set 'security' explicitly on the operation.",
    ),
    Rule(
        id="API002",
        title="Empty security override on mutating endpoint",
        severity="error",
        category="auth-transport",
        owasp="API2:2023 Broken Authentication",
        cwe="CWE-306",
        description="A state-changing operation (POST, PUT, PATCH, DELETE) explicitly overrides authentication with an empty '{}' security object.",
        remediation="Remove '{}' from the operation's 'security' list so callers must authenticate before mutating state.",
    ),
    Rule(
        id="API003",
        title="Plaintext HTTP server URL",
        severity="error",
        category="auth-transport",
        owasp="API8:2023 Security Misconfiguration",
        cwe="CWE-319",
        description="A server URL uses plaintext 'http://' instead of 'https://', exposing credentials and payloads in transit.",
        remediation="Change the server URL scheme to 'https://' and enforce TLS 1.2+ with HSTS.",
    ),
    Rule(
        id="API004",
        title="API key passed in URL query string",
        severity="error",
        category="auth-transport",
        owasp="API2:2023 Broken Authentication",
        cwe="CWE-598",
        description="An apiKey security scheme transmits credentials via 'in: query', leaking secrets in proxy logs, browser history, and Referer headers.",
        remediation="Move the API key to an HTTP request header ('in: header', e.g., 'Authorization' or 'X-API-Key').",
    ),
    Rule(
        id="API005",
        title="HTTP Basic authentication without HTTPS",
        severity="error",
        category="auth-transport",
        owasp="API2:2023 Broken Authentication",
        cwe="CWE-319",
        description="HTTP Basic authentication sends base64-encoded credentials on every request; combined with a plaintext 'http://' server URL, credentials are trivially intercepted.",
        remediation="Use 'https://' for all servers and prefer OAuth 2.0, OIDC, or short-lived bearer tokens over HTTP Basic.",
    ),
    Rule(
        id="API006",
        title="Deprecated or insecure OAuth 2.0 flow",
        severity="error",
        category="auth-transport",
        owasp="API2:2023 Broken Authentication",
        cwe="CWE-287",
        description="OAuth 2.0 'implicit' and Resource Owner Password Credentials ('password') flows are deprecated by RFC 9700 due to token leakage and credential exposure.",
        remediation="Replace 'implicit' or 'password' flows with 'authorizationCode' (with PKCE) or 'clientCredentials'.",
    ),
    Rule(
        id="API007",
        title="Wildcard or overly broad OAuth 2.0 scope",
        severity="warning",
        category="auth-transport",
        owasp="API5:2023 Broken Function Level Authorization",
        cwe="CWE-269",
        description="An OAuth 2.0 scope grants wildcard or unrestricted privileges (e.g. '*', 'admin', 'all', 'full_access'), violating least privilege.",
        remediation="Define granular resource:action scopes (for example 'orders:read', 'orders:write') instead of wildcard or global admin scopes.",
    ),
    Rule(
        id="API008",
        title="Undefined security scheme reference",
        severity="error",
        category="auth-transport",
        owasp="API2:2023 Broken Authentication",
        cwe="CWE-863",
        description="A 'security' requirement references a security scheme name that is not declared under 'components.securitySchemes'.",
        remediation="Declare the referenced scheme under 'components.securitySchemes' or fix the scheme name typo.",
    ),
    Rule(
        id="API009",
        title="Unconstrained path identifier parameter",
        severity="warning",
        category="auth-transport",
        owasp="API1:2023 Broken Object Level Authorization",
        cwe="CWE-639",
        description="A path parameter has an unconstrained string schema without 'format' (e.g. uuid), 'pattern', or 'enum', widening IDOR and injection attack surfaces.",
        remediation="Constrain path parameters with 'format: uuid', a strict regex 'pattern', 'enum', or bounded 'integer' type.",
    ),
    # --- Data Exposure & Injection ---
    Rule(
        id="API010",
        title="Sensitive field exposed in response schema",
        severity="error",
        category="data-injection",
        owasp="API3:2023 Broken Object Property Level Authorization",
        cwe="CWE-200",
        description="A response schema includes a property name associated with credentials, secrets, or sensitive PII (such as password, secret, private_key, ssn, credit_card, api_key, token) without 'writeOnly: true'.",
        remediation="Remove sensitive fields from response DTOs or mark credential input fields with 'writeOnly: true' in shared schemas.",
    ),
    Rule(
        id="API011",
        title="Missing response schema on 2xx response",
        severity="warning",
        category="data-injection",
        owasp="API3:2023 Broken Object Property Level Authorization",
        cwe="CWE-200",
        description="A 2xx response (other than 204 No Content or 202 Accepted) does not define a response schema, preventing response filtering and contract validation.",
        remediation="Add an explicit JSON schema under 'responses.<2xx>.content.<media-type>.schema' defining only the intended output properties.",
    ),
    Rule(
        id="API012",
        title="Request object schema allows additional properties (mass assignment)",
        severity="warning",
        category="data-injection",
        owasp="API3:2023 Broken Object Property Level Authorization",
        cwe="CWE-915",
        description="A request body object schema does not set 'additionalProperties: false', allowing callers to inject unexpected fields (mass assignment / BOPLA).",
        remediation="Set 'additionalProperties: false' on request body object schemas and validate strictly against an allowlist.",
    ),
    Rule(
        id="API013",
        title="Privileged or immutable field writable in request body",
        severity="error",
        category="data-injection",
        owasp="API3:2023 Broken Object Property Level Authorization",
        cwe="CWE-915",
        description="A request body schema exposes a privileged or server-owned field (such as role, is_admin, permissions, balance, verified, tenant_id) without 'readOnly: true'.",
        remediation="Remove privileged fields from write DTOs or mark them 'readOnly: true' so clients cannot modify them.",
    ),
    Rule(
        id="API014",
        title="Unbounded string input missing maxLength",
        severity="warning",
        category="data-injection",
        owasp="API4:2023 Unrestricted Resource Consumption",
        cwe="CWE-400",
        description="A string input parameter or request body property lacks 'maxLength' (and has no fixed-length format or enum), enabling oversized payload DoS.",
        remediation="Add an explicit 'maxLength' (and optionally 'minLength' / 'pattern') to every free-form string input.",
    ),
    Rule(
        id="API015",
        title="Unbounded array input missing maxItems",
        severity="warning",
        category="data-injection",
        owasp="API4:2023 Unrestricted Resource Consumption",
        cwe="CWE-770",
        description="An array input parameter or request body property lacks 'maxItems', allowing callers to send arbitrarily large arrays.",
        remediation="Add 'maxItems' to cap array size on all input schemas.",
    ),
    Rule(
        id="API016",
        title="Unbounded numeric input missing maximum",
        severity="warning",
        category="data-injection",
        owasp="API4:2023 Unrestricted Resource Consumption",
        cwe="CWE-20",
        description="An integer or number input parameter or request body property lacks 'maximum' (or 'exclusiveMaximum'), permitting extreme numeric values.",
        remediation="Define explicit 'minimum' and 'maximum' bounds on numeric inputs (especially pagination limits, quantities, and timeouts).",
    ),
    Rule(
        id="API017",
        title="SSRF-prone URL/callback parameter without allowlist constraint",
        severity="error",
        category="data-injection",
        owasp="API7:2023 Server Side Request Forgery",
        cwe="CWE-918",
        description="An input named like a URL, webhook, callback, redirect, or endpoint lacks a 'pattern' or 'enum' allowlist, creating an SSRF or open-redirect vector.",
        remediation="Restrict URL/callback inputs with an explicit 'enum' or strict HTTPS host 'pattern', and enforce outbound destination allowlists server-side.",
    ),
    Rule(
        id="API018",
        title="Collection endpoint missing pagination parameters",
        severity="warning",
        category="data-injection",
        owasp="API4:2023 Unrestricted Resource Consumption",
        cwe="CWE-770",
        description="A GET endpoint returns an array response without documenting pagination query parameters (such as limit, cursor, page, or offset).",
        remediation="Add bounded pagination query parameters (e.g. 'limit' with 'maximum' and 'cursor' or 'page') to collection endpoints.",
    ),
    # --- Operational Hardening ---
    Rule(
        id="API019",
        title="Missing rate-limit (429) response or rate-limit headers",
        severity="warning",
        category="operational",
        owasp="API4:2023 Unrestricted Resource Consumption",
        cwe="CWE-770",
        description="An operation documents neither a '429' Too Many Requests response nor rate-limit headers ('Retry-After', 'X-RateLimit-*', 'RateLimit-*').",
        remediation="Document a '429' response with 'Retry-After' or 'RateLimit-*' headers and enforce rate limiting at the API gateway.",
    ),
    Rule(
        id="API020",
        title="Missing 401/403 error responses on secured operation",
        severity="warning",
        category="operational",
        owasp="API8:2023 Security Misconfiguration",
        cwe="CWE-755",
        description="A secured operation does not document '401' (Unauthorized) or '403' (Forbidden) error responses.",
        remediation="Document standardized '401' and '403' error responses (e.g. RFC 9457 Problem Details) for secured operations.",
    ),
    Rule(
        id="API021",
        title="Missing 400/422 validation error response",
        severity="info",
        category="operational",
        owasp="API8:2023 Security Misconfiguration",
        cwe="CWE-20",
        description="An operation that accepts parameters or a request body does not document a '400' or '422' client validation error response.",
        remediation="Document a '400' or '422' response schema describing input validation failures.",
    ),
    Rule(
        id="API022",
        title="Wildcard or overly permissive CORS configuration hint",
        severity="warning",
        category="operational",
        owasp="API8:2023 Security Misconfiguration",
        cwe="CWE-942",
        description="The specification documents a wildcard 'Access-Control-Allow-Origin: *' header or permissive CORS extension.",
        remediation="Restrict 'Access-Control-Allow-Origin' to an explicit allowlist of trusted origins rather than '*'.",
    ),
    Rule(
        id="API023",
        title="Unversioned API server URLs and paths",
        severity="info",
        category="operational",
        owasp="API9:2023 Improper Inventory Management",
        cwe="CWE-1059",
        description="Neither server URLs nor API paths include an explicit version segment (such as '/v1' or '/api/v2'), complicating inventory management and deprecation.",
        remediation="Include an explicit API version prefix in 'servers[].url' or path templates (e.g. '/v1/...') and track lifecycle status.",
    ),
    Rule(
        id="API024",
        title="Deprecated operation missing Sunset header or migration guidance",
        severity="warning",
        category="operational",
        owasp="API9:2023 Improper Inventory Management",
        cwe="CWE-1059",
        description="An operation marked 'deprecated: true' does not document a 'Sunset' response header (RFC 8594) or migration/replacement guidance in its description.",
        remediation="Add a 'Sunset' response header and state the replacement endpoint and removal date in the operation description.",
    ),
    Rule(
        id="API025",
        title="Wildcard or missing media type on request or response content",
        severity="warning",
        category="operational",
        owasp="API8:2023 Security Misconfiguration",
        cwe="CWE-436",
        description="A requestBody or response uses a wildcard media type ('*/*') or a mutating requestBody omits 'content', weakening content-type enforcement.",
        remediation="Specify explicit media types such as 'application/json' instead of '*/*'.",
    ),
    # --- AI Agent Usability & Readiness ---
    Rule(
        id="API026",
        title="Missing operationId on operation",
        severity="warning",
        category="agent-usability",
        owasp="AGENT-01 Tool Identification",
        cwe="CWE-1059",
        description="An operation lacks an 'operationId'; AI agents, MCP bridges, and SDK generators rely on stable 'operationId' values as tool names.",
        remediation="Add a concise, unique, verb-noun 'operationId' (for example 'listOrders' or 'create_invoice') to every operation.",
    ),
    Rule(
        id="API027",
        title="Duplicate operationId across operations",
        severity="error",
        category="agent-usability",
        owasp="AGENT-02 Unique Tool Names",
        cwe="CWE-1059",
        description="Multiple operations share the same 'operationId', violating the OpenAPI specification and causing tool-name collisions in MCP and agent frameworks.",
        remediation="Ensure every operation across the specification has a globally unique 'operationId'.",
    ),
    Rule(
        id="API028",
        title="Missing or overly thin operation description",
        severity="warning",
        category="agent-usability",
        owasp="AGENT-03 Tool Intent Clarity",
        cwe="CWE-1059",
        description="An operation lacks a meaningful 'summary'/'description' (fewer than 15 characters combined), leaving AI agents without enough context to choose it reliably.",
        remediation="Provide a clear 'summary' and 'description' explaining what the operation does, its side effects, and when to call it.",
    ),
    Rule(
        id="API029",
        title="Missing parameter or request-property description",
        severity="info",
        category="agent-usability",
        owasp="AGENT-04 Parameter Guidance",
        cwe="CWE-1059",
        description="One or more operation parameters or request body properties lack a 'description', increasing parameter-filling errors by tool-calling agents.",
        remediation="Add a concise 'description' (with expected units or format) to every parameter and request-body property.",
    ),
    Rule(
        id="API030",
        title="Missing request or response examples",
        severity="info",
        category="agent-usability",
        owasp="AGENT-05 Few-Shot Examples",
        cwe="CWE-1059",
        description="An operation's requestBody or 2xx response lacks 'example' or 'examples', depriving AI agents and developers of concrete payload references.",
        remediation="Add realistic 'example' or 'examples' entries to request and 2xx response media types or their schemas.",
    ),
    Rule(
        id="API031",
        title="Deeply nested schema (> 6 levels)",
        severity="warning",
        category="agent-usability",
        owasp="AGENT-06 Context Window Efficiency",
        cwe="CWE-400",
        description="A schema nests objects or arrays more than 6 levels deep, inflating LLM context windows and increasing tool-argument hallucination.",
        remediation="Flatten deeply nested schemas or split complex workflows into smaller focused operations.",
    ),
    Rule(
        id="API032",
        title="Overly large operation or specification surface for agents",
        severity="warning",
        category="agent-usability",
        owasp="AGENT-07 Tool Surface Scope",
        cwe="CWE-1059",
        description="A single operation exposes more than 20 parameters or the specification defines more than 50 operations, degrading agent tool-selection accuracy.",
        remediation="Split large specifications into domain-scoped OpenAPI documents and group excessive query parameters into structured filters.",
    ),
    Rule(
        id="API033",
        title="Unresolved external or missing $ref reference",
        severity="warning",
        category="operational",
        owasp="API9:2023 Improper Inventory Management",
        cwe="CWE-1059",
        description="A '$ref' points to a remote URL, a path outside the spec root directory, a missing local file, or a non-existent JSON Pointer fragment, leaving referenced operations or schemas unaudited.",
        remediation="Bundle external schemas locally within the specification root directory, fix broken JSON Pointer targets, or pass '--allow-parent-refs' only for trusted multi-directory layouts.",
    ),
    Rule(
        id="API034",
        title="Plaintext HTTP URL in OAuth 2.0 or OpenID Connect scheme",
        severity="error",
        category="auth-transport",
        owasp="API8:2023 Security Misconfiguration",
        cwe="CWE-319",
        description="An OAuth 2.0 flow URL (authorizationUrl, tokenUrl, refreshUrl) or OpenID Connect discovery URL uses plaintext 'http://' instead of 'https://', exposing tokens and authorization codes in transit.",
        remediation="Use 'https://' for all OAuth 2.0 and OpenID Connect endpoints.",
    ),
    Rule(
        id="API035",
        title="Privileged or destructive operation lacks explicit privileged OAuth scope",
        severity="error",
        category="auth-transport",
        owasp="API5:2023 Broken Function Level Authorization",
        cwe="CWE-285",
        description="An administrative, internal, bulk, or DELETE operation protected by OAuth 2.0 / OpenID Connect either specifies empty scopes ('[]') or lacks an explicit privileged scope (such as admin, write, delete, or manage).",
        remediation="Assign explicit least-privilege administrative or write/delete OAuth scopes (e.g. 'admin:write' or 'users:delete') to privileged and destructive endpoints.",
    ),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULE_LIST}
RULE_ORDER: list[str] = [r.id for r in _RULE_LIST]
