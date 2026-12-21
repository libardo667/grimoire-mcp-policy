"""Grimoire's connection and book policy, with an in-memory store for the demo."""

import hashlib
import secrets
from dataclasses import dataclass


@dataclass
class Book:
    value: int = 0
    ai_enabled: bool = True
    ai_policy_revision: int = 1

    def set_enabled(self, enabled: bool) -> None:
        self.ai_enabled = enabled
        self.ai_policy_revision += 1


@dataclass(frozen=True)
class Grant:
    ai_policy_revision: int
    allow_write: bool


def object_schema(properties: dict, required: list[str]) -> dict:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


# A closed catalog. The policy and discovery handlers use the same names.
TOOLS = {
    "read_counter": "Read the counter in one project.",
    "increment": "Add one to the counter in one project.",
}


class ProjectService:
    """One event loop. No await or external I/O between grant check and effect."""

    def __init__(self) -> None:
        self.books = {"green": Book(), "blue": Book()}
        self.connections: dict[str, str] = {}
        self.grants: dict[tuple[str, str], Grant] = {}
        self.receipts: dict[tuple[str, str, str, str], int] = {}
        self.audit: list[tuple[str, str]] = []

    def issue(self, book_id: str, *, write: bool) -> str:
        # A new connection, even if another credential already has this grant.
        token = secrets.token_urlsafe(32)
        principal = secrets.token_hex(16)
        self.connections[hashlib.sha256(token.encode()).hexdigest()] = principal
        self.grants[principal, book_id] = Grant(self.books[book_id].ai_policy_revision, write)
        return token

    def authenticate(self, token: str) -> str | None:
        return self.connections.get(hashlib.sha256(token.encode()).hexdigest())

    def revoke(self, token: str) -> None:
        self.connections.pop(hashlib.sha256(token.encode()).hexdigest(), None)

    def scope(self, principal: str, book_id: str, *, write: bool) -> Book:
        grant = self.grants.get((principal, book_id))
        if grant is None or (write and not grant.allow_write):
            raise PermissionError
        book = self.books.get(book_id)
        if (
            book is None
            or not book.ai_enabled
            or book.ai_policy_revision != grant.ai_policy_revision
        ):
            raise PermissionError
        return book

    def tools(self) -> list[dict]:
        book = {"book_id": {"type": "string", "minLength": 1, "maxLength": 64}}
        key = {"request_key": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": r"\S"}}
        return [
            {
                "name": name,
                "description": description,
                "inputSchema": object_schema(book | key, ["book_id", "request_key"])
                if name == "increment"
                else object_schema(book, ["book_id"]),
            }
            for name, description in TOOLS.items()
        ]

    def call(self, token: str, name: str, args: dict) -> dict:
        principal = self.authenticate(token)
        book_id = args.get("book_id")
        if (
            principal is None
            or name not in TOOLS
            or not isinstance(book_id, str)
            or not 1 <= len(book_id) <= 64
        ):
            raise PermissionError
        write = name == "increment"
        # A receipt is protected by the same live grant as a new call.
        book = self.scope(principal, book_id, write=write)
        if not write:
            if set(args) != {"book_id"}:
                raise PermissionError
            return {"value": book.value}
        key = args.get("request_key")
        if (
            set(args) != {"book_id", "request_key"}
            or not isinstance(key, str)
            or not key.strip()
            or len(key) > 64
        ):
            raise PermissionError
        receipt = (principal, book_id, name, key)
        if receipt not in self.receipts:
            book.value += 1
            self.receipts[receipt] = book.value
        return {"value": self.receipts[receipt]}
