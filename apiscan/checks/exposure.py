"""API3:2023 Broken Object Property Level Authorization (excessive data exposure).

Looks at the JSON the API returns and reports
  - field names that normally should never leave the server (password hashes, secrets...)
  - fields that are returned but not documented in the OpenAPI response schema.
Only field names are reported, never the values.
"""
import re

from ..http import json_or_none, ok
from ..models import Finding

OWASP = "API3:2023 Broken Object Property Level Authorization"
SENSITIVE = re.compile(r"pass(word|wd)?(_?hash)?$|secret|api_?key|private_?key|ssn|card_?number|cvv|salt$", re.I)


def walk_keys(node, prefix=""):
    """Yield every key path in a JSON document (lists are sampled on the first item)."""
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else key
            yield key, path
            yield from walk_keys(value, path)
    elif isinstance(node, list) and node:
        yield from walk_keys(node[0], prefix + "[]")


def run(ctx) -> list:
    findings = []
    for op in ctx.readable():
        path = op.fill(ctx.params_a())
        response = ctx.client.request("GET", path, token=ctx.token_for(op))
        data = json_or_none(response)
        if not ok(response) or data is None:
            continue

        sensitive = sorted({full for key, full in walk_keys(data) if SENSITIVE.search(key)})
        if sensitive:
            findings.append(Finding(
                check="exposure", owasp=OWASP, severity="medium",
                title="Response contains sensitive-looking fields",
                method="GET", path=op.path,
                evidence=f"GET {path} returned the field(s): {', '.join(sensitive)}.",
                remediation="Build responses from an explicit allow-list of fields (a response "
                            "schema or serializer) instead of returning the stored object.",
            ))

        if op.response_fields is not None:
            sample = data[0] if isinstance(data, list) and data else data
            if isinstance(sample, dict):
                extra = sorted(set(sample) - op.response_fields)
                if extra:
                    findings.append(Finding(
                        check="exposure", owasp=OWASP, severity="low",
                        title="Response contains fields that are not in the API specification",
                        method="GET", path=op.path,
                        evidence=f"GET {path} returned undocumented field(s): {', '.join(extra)}.",
                        remediation="Either document the fields or stop returning them. Undocumented "
                                    "fields are often internal data that leaked by accident.",
                    ))
    return findings
