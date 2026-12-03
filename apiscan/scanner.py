"""Glue: load config and spec, get tokens, run every check, collect findings."""
from dataclasses import dataclass

from .checks import ALL_CHECKS, Context
from .config import Config, ConfigError, resolve_user
from .http import Client
from .models import severity_rank
from .spec import load_spec, parse_operations


@dataclass
class ScanResult:
    base_url: str
    operations: int
    requests_sent: int
    findings: list
    skipped: list     # human-readable notes about checks that could not run


def run_scan(config: Config) -> ScanResult:
    if not config.authorized:
        raise ConfigError(
            "Refusing to scan: set 'authorized: true' in the config file to confirm that you "
            "own this API or have written permission to test it.")
    client = Client(config.base_url, delay=config.delay)
    operations = parse_operations(load_spec(config.spec))

    users = {name: resolve_user(name, settings, client) for name, settings in config.users.items()}
    names = list(users)
    ctx = Context(
        client=client, config=config, operations=operations,
        user_a=users[names[0]] if names else None,
        user_b=users[names[1]] if len(names) > 1 else None,
    )

    skipped = []
    if ctx.user_a is None:
        skipped.append("auth, bola, mass_assignment: no test user configured")
    elif ctx.user_b is None:
        skipped.append("bola: needs a second test user")
    if not config.rate_limit:
        skipped.append("rate_limit: no 'rate_limit' section in the config")
    if not (config.allow_writes and config.mass_assignment):
        skipped.append("mass_assignment: needs 'allow_writes: true' and a 'mass_assignment' section")

    findings = []
    for check in ALL_CHECKS:
        findings.extend(check.run(ctx))
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.check, f.path))
    return ScanResult(config.base_url, len(operations), client.requests_sent, findings, skipped)
