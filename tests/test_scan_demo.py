"""End-to-end: the scanner must find the planted flaws, and stay quiet on the fixed API."""
import json

import pytest

from apiscan.config import Config, ConfigError
from apiscan.models import severity_rank
from apiscan.report import to_html, to_json
from apiscan.scanner import run_scan


@pytest.fixture(scope="module")
def vulnerable_result(vulnerable_config):
    return run_scan(vulnerable_config)


@pytest.fixture(scope="module")
def fixed_result(fixed_config):
    return run_scan(fixed_config)


def titles(result, check):
    return [(f.path, f.title) for f in result.findings if f.check == check]


def test_bola_found_on_note(vulnerable_result):
    assert ("/notes/{noteId}", "A user can read an object that belongs to another user") in titles(vulnerable_result, "bola")


def test_missing_authentication_found(vulnerable_result):
    assert ("/admin/stats", "Protected endpoint answers without authentication") in titles(vulnerable_result, "auth")


def test_unverified_jwt_found(vulnerable_result):
    found = {title for _, title in titles(vulnerable_result, "auth")}
    assert "JWT signature is not verified" in found
    assert "Unsigned JWT (alg=none) is accepted" in found


def test_password_hash_exposure_found(vulnerable_result):
    evidence = [f.evidence for f in vulnerable_result.findings if f.check == "exposure" and f.severity == "medium"]
    assert any("password_hash" in text for text in evidence)


def test_mass_assignment_found(vulnerable_result):
    assert titles(vulnerable_result, "mass_assignment")


def test_rate_limit_found(vulnerable_result):
    assert titles(vulnerable_result, "rate_limit")


def test_cors_stack_trace_and_debug_route_found(vulnerable_result):
    found = {title for _, title in titles(vulnerable_result, "misconfig")}
    assert "CORS policy reflects any origin and allows credentials" in found
    assert "Error response leaks internal details (stack trace)" in found
    assert ("/debug/config", "Undocumented endpoint is reachable without authentication") in titles(vulnerable_result, "inventory")


def test_fixed_api_has_nothing_above_info(fixed_result):
    serious = [f for f in fixed_result.findings if severity_rank(f.severity) > severity_rank("info")]
    assert serious == []


def test_reports_do_not_contain_tokens_or_hash_values(vulnerable_result):
    report = to_json(vulnerable_result)
    data = json.loads(report)
    assert data["summary"]["high"] >= 1
    assert "eyJ" not in report            # no JWT in the evidence
    assert "scrypt:" not in report        # field names only, never the hash value
    assert "pbkdf2:" not in report


def test_html_report_escapes_markup(vulnerable_result):
    vulnerable_result.findings[0].evidence = "<script>alert(1)</script>"
    html = to_html(vulnerable_result)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_scan_refuses_without_authorization(vulnerable_config):
    config = Config(base_url=vulnerable_config.base_url, spec=vulnerable_config.spec, authorized=False)
    with pytest.raises(ConfigError):
        run_scan(config)
