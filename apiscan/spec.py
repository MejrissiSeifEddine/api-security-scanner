"""Read an OpenAPI 3 file and turn it into a flat list of operations."""
import json
import re
from dataclasses import dataclass, field

import yaml

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


@dataclass
class Operation:
    method: str                      # upper case
    path: str                        # template, e.g. /notes/{noteId}
    secured: bool                    # does the spec say it needs authentication?
    path_params: dict = field(default_factory=dict)   # name -> example value or None
    body_example: dict | None = None
    response_fields: set | None = None                # documented top-level fields

    def param_names(self) -> list:
        return re.findall(r"{([^}]+)}", self.path)

    def fill(self, values: dict) -> str:
        """Replace {param} placeholders. Falls back to the spec example, then to 1."""
        def sub(match):
            name = match.group(1)
            value = values.get(name)
            if value is None:
                value = self.path_params.get(name)
            return str(1 if value is None else value)
        return re.sub(r"{([^}]+)}", sub, self.path)


def load_spec(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    return json.loads(text) if path.endswith(".json") else yaml.safe_load(text)


def _resolve(spec: dict, node):
    """Follow local '#/...' references. Remote references are not supported."""
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 20:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        target = spec
        for part in ref[2:].split("/"):
            target = target.get(part, {}) if isinstance(target, dict) else {}
        node = target
        seen += 1
    return node if isinstance(node, dict) else {}


def _sample(spec: dict, schema: dict):
    schema = _resolve(spec, schema)
    if "example" in schema:
        return schema["example"]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {name: _sample(spec, sub) for name, sub in schema.get("properties", {}).items()}
    if kind == "array":
        return [_sample(spec, schema.get("items", {}))]
    return {"integer": 1, "number": 1, "boolean": True}.get(kind, "test")


def _json_schema(spec: dict, container: dict) -> dict:
    content = _resolve(spec, container).get("content", {})
    return _resolve(spec, content.get("application/json", {}).get("schema", {}))


def parse_operations(spec: dict) -> list:
    operations = []
    global_security = spec.get("security", [])
    for path, item in (spec.get("paths") or {}).items():
        item = _resolve(spec, item)
        shared_params = item.get("parameters", [])
        for method in HTTP_METHODS:
            if method not in item:
                continue
            op = item[method]
            # An explicit empty list on the operation means "public".
            secured = bool(op.get("security", global_security))

            path_params = {}
            for param in shared_params + op.get("parameters", []):
                param = _resolve(spec, param)
                if param.get("in") == "path":
                    example = param.get("example", _resolve(spec, param.get("schema", {})).get("example"))
                    path_params[param["name"]] = example

            body_example = None
            if "requestBody" in op:
                media = _resolve(spec, op["requestBody"]).get("content", {}).get("application/json", {})
                if "example" in media:
                    body_example = media["example"]
                elif "schema" in media:
                    body_example = _sample(spec, media["schema"])

            response_fields = None
            for status in ("200", "201"):
                if status in op.get("responses", {}):
                    schema = _json_schema(spec, op["responses"][status])
                    if schema.get("type") == "array":
                        schema = _resolve(spec, schema.get("items", {}))
                    if schema.get("properties"):
                        response_fields = set(schema["properties"])
                    break

            operations.append(Operation(method.upper(), path, secured, path_params, body_example, response_fields))
    return operations
