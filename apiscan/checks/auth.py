"""API2:2023 Broken Authentication.

For every GET operation the spec marks as protected, replay the request
without a token, with a junk token, and (for JWTs) with a broken signature
and with the "none" algorithm. A protected endpoint must refuse all four.
"""
import base64
import json

from ..http import ok
from ..models import Finding

OWASP = "API2:2023 Broken Authentication"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def tampered_signature(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    first = "A" if parts[2][0] != "A" else "B"
    return ".".join([parts[0], parts[1], first + parts[2][1:]])


def alg_none(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    return f"{header}.{parts[1]}."


def run(ctx) -> list:
    findings = []
    if not ctx.user_a or not ctx.user_a.token:
        return findings
    token = ctx.user_a.token
    attempts = [
        ("no token", None, "high", "Protected endpoint answers without authentication"),
        ("junk token", "not-a-real-token", "high", "Protected endpoint accepts an invalid token"),
        ("JWT with altered signature", tampered_signature(token), "critical", "JWT signature is not verified"),
        ("JWT with alg=none", alg_none(token), "critical", "Unsigned JWT (alg=none) is accepted"),
    ]
    for op in ctx.readable():
        if not op.secured:
            continue
        path = op.fill(ctx.params_a())
        baseline = ctx.client.request("GET", path, token=token)
        if not ok(baseline):
            continue  # cannot judge an endpoint that does not work with a valid token
        for label, bad_token, severity, title in attempts:
            if label != "no token" and bad_token is None:
                continue
            response = ctx.client.request("GET", path, token=bad_token)
            if ok(response):
                findings.append(Finding(
                    check="auth", owasp=OWASP, severity=severity, title=title,
                    method="GET", path=op.path,
                    evidence=f"GET {path} with {label} returned {response.status_code} "
                             f"(valid token returned {baseline.status_code}).",
                    remediation="Verify the token (signature, algorithm allow-list, expiry) on every "
                                "protected route, in one shared middleware rather than per handler.",
                ))
    return findings
