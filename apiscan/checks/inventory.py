"""API9:2023 Improper Inventory Management.

Asks for a short, fixed list of well-known debug and documentation paths.
Any that answer 200 without authentication and are not described in the
OpenAPI file are reported. This is a dozen requests, not a directory brute force.
"""
from ..http import ok
from ..models import Finding

OWASP = "API9:2023 Improper Inventory Management"
DEFAULT_PATHS = [
    "/debug", "/debug/config", "/admin", "/actuator", "/actuator/env", "/metrics",
    "/swagger.json", "/openapi.json", "/api-docs", "/.env", "/server-status", "/v1",
]
SENSITIVE_HINTS = ("debug", "actuator", ".env", "admin", "server-status")


def run(ctx) -> list:
    findings = []
    documented = {op.path for op in ctx.operations}
    for path in (ctx.config.probe_paths or DEFAULT_PATHS):
        if path in documented:
            continue
        response = ctx.client.request("GET", path)
        if not ok(response) or not response.content:
            continue
        sensitive = any(hint in path for hint in SENSITIVE_HINTS)
        findings.append(Finding(
            check="inventory", owasp=OWASP, severity="medium" if sensitive else "low",
            title="Undocumented endpoint is reachable without authentication",
            method="GET", path=path,
            evidence=f"GET {path} returned {response.status_code} "
                     f"({len(response.content)} bytes) and is not in the OpenAPI file.",
            remediation="Remove debug and legacy routes from production builds, or protect and document them.",
        ))
    return findings
