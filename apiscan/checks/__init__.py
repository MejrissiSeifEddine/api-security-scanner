"""The checks. Each module exposes run(ctx) -> list[Finding]."""
from dataclasses import dataclass

from ..config import Config, User
from ..http import Client
from . import auth, bola, exposure, inventory, mass_assignment, misconfig, rate_limit


@dataclass
class Context:
    client: Client
    config: Config
    operations: list
    user_a: User | None = None
    user_b: User | None = None

    def readable(self) -> list:
        """GET operations only: the default scan never changes data."""
        return [op for op in self.operations if op.method == "GET"]

    def token_for(self, op):
        """Token of user A for secured operations, nothing for public ones."""
        return self.user_a.token if (op.secured and self.user_a) else None

    def params_a(self) -> dict:
        return self.user_a.params if self.user_a else {}


ALL_CHECKS = [auth, bola, exposure, rate_limit, mass_assignment, misconfig, inventory]
