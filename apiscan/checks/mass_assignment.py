"""API3:2023 Broken Object Property Level Authorization (mass assignment).

This is the only check that writes data, so it runs only when the config has
both `allow_writes: true` and a `mass_assignment` section. It sends an update
on user A's own object with extra fields the client should not control
(e.g. role), then reads the object back to see whether they were stored.
"""
from ..http import json_or_none, ok
from ..models import Finding

OWASP = "API3:2023 Broken Object Property Level Authorization"


def run(ctx) -> list:
    settings = ctx.config.mass_assignment
    if not (settings and ctx.config.allow_writes and ctx.user_a and ctx.user_a.token):
        return []
    method = settings.get("method", "PATCH").upper()
    path = settings["path"]
    verify_path = settings.get("verify_path", path)
    fields = settings.get("fields") or {}
    token = ctx.user_a.token

    before = json_or_none(ctx.client.request("GET", verify_path, token=token))
    body = dict(settings.get("body") or {})
    body.update(fields)
    ctx.client.request(method, path, token=token, json=body)
    after_response = ctx.client.request("GET", verify_path, token=token)
    after = json_or_none(after_response)
    if not ok(after_response) or not isinstance(after, dict):
        return []

    before = before if isinstance(before, dict) else {}
    accepted = sorted(name for name, value in fields.items()
                      if after.get(name) == value and before.get(name) != value)
    if not accepted:
        return []
    return [Finding(
        check="mass_assignment", owasp=OWASP, severity="high",
        title="Client can set fields it should not control (mass assignment)",
        method=method, path=path,
        evidence=f"{method} {path} with extra field(s) {', '.join(accepted)}: the new value was "
                 f"stored and is returned by GET {verify_path}.",
        remediation="Copy only an explicit allow-list of fields from the request body into the "
                    "stored object. Never bind the whole body to the model.",
    )]
