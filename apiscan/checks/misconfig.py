"""API8:2023 Security Misconfiguration.

Four small tests on answers the API already gives:
  - CORS: does it trust any website that asks?
  - security headers on JSON answers
  - software version banners
  - verbose errors: does a malformed parameter produce a stack trace?
"""
import re

from ..http import ok
from ..models import Finding

OWASP = "API8:2023 Security Misconfiguration"
TEST_ORIGIN = "https://apiscan-untrusted-origin.example"
STACK_TRACE = re.compile(
    r"Traceback \(most recent call last\)|\bat [\w.$]+\([\w.]+\.java:\d+\)|"
    r"File \"[^\"]+\", line \d+|SQL syntax|ORA-\d{5}|System\.\w+Exception", re.I)
MALFORMED = "'%22"   # a quote and an encoded double quote


def _first_working(ctx):
    for op in ctx.readable():
        path = op.fill(ctx.params_a())
        response = ctx.client.request("GET", path, token=ctx.token_for(op), headers={"Origin": TEST_ORIGIN})
        if ok(response):
            return op, path, response
    return None, None, None


def run(ctx) -> list:
    findings = []
    op, path, response = _first_working(ctx)
    if op is None:
        return findings
    headers = {k.lower(): v for k, v in response.headers.items()}

    allow_origin = headers.get("access-control-allow-origin")
    with_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allow_origin == TEST_ORIGIN:
        findings.append(Finding(
            check="misconfig", owasp=OWASP, severity="high" if with_credentials else "medium",
            title="CORS policy reflects any origin" + (" and allows credentials" if with_credentials else ""),
            method="GET", path=op.path,
            evidence=f"Request with 'Origin: {TEST_ORIGIN}' was answered with "
                     f"'Access-Control-Allow-Origin: {allow_origin}'"
                     + (" and 'Access-Control-Allow-Credentials: true'." if with_credentials else "."),
            remediation="Answer with Access-Control-Allow-Origin only for an explicit list of trusted origins.",
        ))
    elif allow_origin == "*":
        findings.append(Finding(
            check="misconfig", owasp=OWASP, severity="info",
            title="CORS allows every origin (without credentials)",
            method="GET", path=op.path,
            evidence="Access-Control-Allow-Origin: *",
            remediation="Fine for public data. For anything user-specific, list trusted origins instead.",
        ))

    missing = []
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if op.secured and "no-store" not in headers.get("cache-control", "").lower():
        missing.append("Cache-Control: no-store (on an authenticated answer)")
    if ctx.client.base_url.startswith("https://") and "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security")
    if missing:
        findings.append(Finding(
            check="misconfig", owasp=OWASP, severity="low",
            title="Recommended security headers are missing",
            method="GET", path=op.path,
            evidence="Missing: " + "; ".join(missing) + ".",
            remediation="Set these headers once, in the framework's response hook or at the reverse proxy.",
        ))

    banners = [f"{name}: {headers[name]}" for name in ("server", "x-powered-by")
               if name in headers and re.search(r"\d", headers[name])]
    if banners:
        findings.append(Finding(
            check="misconfig", owasp=OWASP, severity="info",
            title="Software version is disclosed in response headers",
            method="GET", path=op.path,
            evidence="; ".join(banners),
            remediation="Remove or genericise version banners at the reverse proxy.",
        ))

    for candidate in ctx.readable():
        names = candidate.param_names()
        if not names:
            continue
        values = dict(ctx.params_a())
        values[names[-1]] = MALFORMED
        bad_path = candidate.fill(values)
        bad = ctx.client.request("GET", bad_path, token=ctx.token_for(candidate))
        if bad is not None and STACK_TRACE.search(bad.text or ""):
            findings.append(Finding(
                check="misconfig", owasp=OWASP, severity="medium",
                title="Error response leaks internal details (stack trace)",
                method="GET", path=candidate.path,
                evidence=f"GET {bad_path} returned {bad.status_code} with a stack trace or "
                         f"database error text in the body.",
                remediation="Return a generic error message to the client and keep the details in "
                            "server logs. Disable debug mode outside development.",
            ))
    return findings
