"""Unit tests that need no server."""
import base64
import json
import os

from apiscan.checks.auth import alg_none, tampered_signature
from apiscan.checks.exposure import SENSITIVE, walk_keys
from apiscan.cli import main
from apiscan.spec import load_spec, parse_operations

SPEC = os.path.join(os.path.dirname(__file__), "..", "demo", "openapi.yaml")


def operations():
    return {(op.method, op.path): op for op in parse_operations(load_spec(SPEC))}


def test_spec_lists_all_operations():
    assert set(operations()) == {
        ("GET", "/health"), ("POST", "/login"), ("GET", "/notes"), ("GET", "/notes/{noteId}"),
        ("GET", "/users/me"), ("PATCH", "/users/me"), ("GET", "/admin/stats")}


def test_spec_security_inheritance_and_override():
    ops = operations()
    assert ops[("GET", "/notes")].secured is True       # inherits the global requirement
    assert ops[("GET", "/health")].secured is False     # "security: []" means public
    assert ops[("POST", "/login")].secured is False


def test_spec_resolves_refs_and_builds_body_example():
    ops = operations()
    assert ops[("GET", "/users/me")].response_fields == {"id", "username", "role", "display_name"}
    assert ops[("GET", "/notes")].response_fields == {"id", "owner_id", "text"}   # array of $ref
    assert ops[("POST", "/login")].body_example == {"username": "test", "password": "test"}


def test_path_filling():
    op = operations()[("GET", "/notes/{noteId}")]
    assert op.param_names() == ["noteId"]
    assert op.fill({"noteId": 42}) == "/notes/42"
    assert op.fill({}) == "/notes/1"


def test_jwt_mutations():
    token = "aGVhZGVy.cGF5bG9hZA.c2lnbmF0dXJl"
    changed = tampered_signature(token)
    assert changed != token and changed.split(".")[:2] == token.split(".")[:2]
    none = alg_none(token)
    header = none.split(".")[0]
    assert json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))["alg"] == "none"
    assert none.endswith(".")
    assert tampered_signature("opaque-token") is None and alg_none("opaque-token") is None


def test_sensitive_field_names():
    for name in ("password", "password_hash", "passwd", "api_key", "apiKey", "client_secret", "cvv"):
        assert SENSITIVE.search(name), name
    for name in ("id", "username", "display_name", "passport_photo_url", "text"):
        assert not SENSITIVE.search(name), name


def test_walk_keys_handles_nesting_and_lists():
    doc = {"user": {"profile": {"password": "x"}}, "items": [{"api_key": "y"}]}
    assert {path for _, path in walk_keys(doc)} == {
        "user", "user.profile", "user.profile.password", "items", "items[].api_key"}


def test_cli_reports_missing_config(tmp_path, capsys):
    assert main(["--config", str(tmp_path / "missing.yaml")]) == 2
    assert "apiscan:" in capsys.readouterr().err
