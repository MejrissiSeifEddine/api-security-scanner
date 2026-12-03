"""Start the demo API on a free local port, in both modes, for the tests."""
import os
import threading

import pytest
from werkzeug.serving import make_server

from apiscan.config import Config
from demo.app import create_app

SPEC = os.path.join(os.path.dirname(__file__), "..", "demo", "openapi.yaml")


def _serve(vulnerable: bool):
    server = make_server("127.0.0.1", 0, create_app(vulnerable=vulnerable), threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def _config(base_url: str) -> Config:
    def user(name, note_id):
        return {"login": {"path": "/login", "body": {"username": name, "password": f"{name}-demo-password"}},
                "params": {"noteId": note_id}}
    return Config(
        base_url=base_url, spec=SPEC, authorized=True, allow_writes=True, delay=0,
        users={"alice": user("alice", 1), "bob": user("bob", 2)},
        rate_limit={"method": "POST", "path": "/login", "requests": 10,
                    "body": {"username": "rate-limit-probe", "password": "wrong-on-purpose"}},
        mass_assignment={"method": "PATCH", "path": "/users/me", "fields": {"role": "admin"}},
    )


@pytest.fixture(scope="session")
def vulnerable_config():
    server, url = _serve(vulnerable=True)
    yield _config(url)
    server.shutdown()


@pytest.fixture(scope="session")
def fixed_config():
    server, url = _serve(vulnerable=False)
    yield _config(url)
    server.shutdown()
