"""Load the scan configuration file and obtain the two test-user tokens."""
import os
from dataclasses import dataclass, field

import yaml

from .http import Client, json_or_none


class ConfigError(Exception):
    pass


@dataclass
class User:
    name: str
    token: str | None = None
    params: dict = field(default_factory=dict)   # path parameter values this user owns


@dataclass
class Config:
    base_url: str
    spec: str
    authorized: bool = False
    allow_writes: bool = False
    delay: float = 0.1
    users: dict = field(default_factory=dict)    # raw user settings from the file
    rate_limit: dict | None = None
    mass_assignment: dict | None = None
    probe_paths: list | None = None


def load_config(path: str) -> Config:
    with open(path, encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    for key in ("base_url", "spec"):
        if not raw.get(key):
            raise ConfigError(f"'{key}' is required in {path}")
    spec = raw["spec"]
    if not os.path.isabs(spec):
        spec = os.path.join(os.path.dirname(os.path.abspath(path)), spec)
    return Config(
        base_url=raw["base_url"],
        spec=spec,
        authorized=bool(raw.get("authorized", False)),
        allow_writes=bool(raw.get("allow_writes", False)),
        delay=float(raw.get("delay", 0.1)),
        users=raw.get("users") or {},
        rate_limit=raw.get("rate_limit"),
        mass_assignment=raw.get("mass_assignment"),
        probe_paths=raw.get("probe_paths"),
    )


def resolve_user(name: str, settings: dict, client: Client) -> User:
    """A token can be given directly, through an environment variable, or by a login call."""
    user = User(name=name, params=settings.get("params") or {})
    if settings.get("token"):
        user.token = settings["token"]
    elif settings.get("token_env"):
        user.token = os.environ.get(settings["token_env"])
        if not user.token:
            raise ConfigError(f"environment variable {settings['token_env']} is empty (user {name})")
    elif settings.get("login"):
        login = settings["login"]
        response = client.request(login.get("method", "POST"), login["path"], json=login.get("body"))
        data = json_or_none(response)
        token_field = login.get("token_field", "token")
        if not isinstance(data, dict) or token_field not in data:
            status = "no answer" if response is None else response.status_code
            raise ConfigError(f"login failed for user {name} ({status})")
        user.token = data[token_field]
    return user
