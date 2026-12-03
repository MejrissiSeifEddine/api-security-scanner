"""API1:2023 Broken Object Level Authorization (BOLA, also called IDOR).

User A owns some objects (their ids are listed in the config file). The check
asks for A's object with A's token, then asks for the same object with B's
token. If B gets it too, the API is not checking who owns the object.
"""
from ..http import ok
from ..models import Finding

OWASP = "API1:2023 Broken Object Level Authorization"


def run(ctx) -> list:
    findings = []
    a, b = ctx.user_a, ctx.user_b
    if not (a and b and a.token and b.token):
        return findings
    for op in ctx.readable():
        # Only test parameters that the config says belong to A and not to B.
        owned = [name for name in op.param_names()
                 if name in a.params and a.params[name] != b.params.get(name)]
        if not owned:
            continue
        path = op.fill(a.params)
        as_owner = ctx.client.request("GET", path, token=a.token)
        if not ok(as_owner):
            continue
        as_other = ctx.client.request("GET", path, token=b.token)
        if ok(as_other):
            same = as_other.content == as_owner.content
            findings.append(Finding(
                check="bola", owasp=OWASP, severity="high",
                title="A user can read an object that belongs to another user",
                method="GET", path=op.path,
                evidence=f"GET {path}: owner '{a.name}' got {as_owner.status_code}, other user "
                         f"'{b.name}' got {as_other.status_code}"
                         + (" with an identical body." if same else " with a different body (review by hand)."),
                remediation="Check ownership on the server for every object lookup, e.g. filter the "
                            "query by the authenticated user's id, and answer 404 otherwise.",
            ))
    return findings
