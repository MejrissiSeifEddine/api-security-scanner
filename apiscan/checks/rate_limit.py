"""API4:2023 Unrestricted Resource Consumption (missing rate limiting).

Runs only when the config file names an endpoint to test (typically the login
route with a wrong password). Sends a small, fixed number of requests and
looks for any sign of throttling: a 429 answer or rate-limit headers.
"""
from ..models import Finding

OWASP = "API4:2023 Unrestricted Resource Consumption"
MAX_REQUESTS = 50   # hard ceiling so the check can never turn into a flood
LIMIT_HEADERS = ("ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit",
                 "x-ratelimit-remaining", "retry-after")


def run(ctx) -> list:
    settings = ctx.config.rate_limit
    if not settings:
        return []
    method = settings.get("method", "POST").upper()
    path = settings["path"]
    count = min(int(settings.get("requests", 20)), MAX_REQUESTS)

    statuses = []
    for _ in range(count):
        response = ctx.client.request(method, path, json=settings.get("body"))
        if response is None:
            continue
        statuses.append(response.status_code)
        throttled = response.status_code == 429
        advertised = any(h in {k.lower() for k in response.headers} for h in LIMIT_HEADERS)
        if throttled or advertised:
            return []
    if not statuses:
        return []
    return [Finding(
        check="rate_limit", owasp=OWASP, severity="medium",
        title="No rate limiting observed",
        method=method, path=path,
        evidence=f"{len(statuses)} consecutive requests to {method} {path}: no 429 answer and no "
                 f"rate-limit header (statuses seen: {sorted(set(statuses))}).",
        remediation="Limit attempts per account and per client address on authentication and other "
                    "expensive routes, and answer 429 with a Retry-After header.",
    )]
