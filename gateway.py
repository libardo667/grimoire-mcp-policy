"""Client-side slice of Grimoire's exact-allowlist MCP bridge."""

import re
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

_TOOL_NAME = re.compile(r"^[a-zA-Z0-9_.-]{1,120}$")


@dataclass(frozen=True)
class WritePolicy:
    destination: str
    idempotency_argument: str

    def __post_init__(self):
        if not self.destination.strip():
            raise ValueError("External MCP tools require an explicit destination.")
        if not self.idempotency_argument.strip():
            raise ValueError("MCP write tools require an idempotency argument.")


def validate_catalog(tools, policies: dict[str, WritePolicy]) -> None:
    discovered = {tool.name: tool.input_schema for tool in tools}
    if len(discovered) != len(tools):
        raise ValueError("Duplicate tool names in discovery.")
    if set(policies) - set(discovered):
        raise ValueError("MCP server did not advertise every allowlisted tool.")
    for name, policy in policies.items():
        if not _TOOL_NAME.fullmatch(name):
            raise ValueError("Invalid MCP name.")
        schema = discovered[name]
        # Check the server's original required list, before any client normalization.
        required = schema.get("required")
        properties = schema.get("properties")
        if schema.get("type") != "object" or not isinstance(properties, dict):
            raise ValueError("MCP tool input schema must be an object.")
        key = policy.idempotency_argument
        field = properties.get(key)
        if not isinstance(field, dict) or field.get("type") != "string":
            raise ValueError("Idempotency argument must be a string field.")
        if not isinstance(required, list) or key not in required:
            raise ValueError("Idempotency argument must be required by the server schema.")


@asynccontextmanager
async def client_for(app, token: str, destination: str):
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        headers={"Authorization": f"Bearer {token}"},
        trust_env=False,
    ) as http:
        transport = streamable_http_client(destination, http_client=http)
        async with Client(transport, read_timeout_seconds=5) as client:
            yield client


@asynccontextmanager
async def gateway(app, token: str, destination: str, policies: dict[str, WritePolicy]):
    """Expose only the configured tools. Check the target before sending credentials."""
    allowed = policies.copy()
    if not allowed or any(policy.destination != destination for policy in allowed.values()):
        raise ValueError("Unexpected MCP destination.")
    async with client_for(app, token, destination) as client:
        page = await client.list_tools()
        if page.next_cursor is not None:
            raise ValueError("This example requires a single discovery page.")
        validate_catalog(page.tools, allowed)

        async def dispatch(name: str, arguments: dict):
            policy = allowed.get(name)
            if policy is None:
                raise PermissionError("Tool not configured for this destination.")
            key = arguments.get(policy.idempotency_argument)
            if not isinstance(key, str) or not key.strip():
                raise PermissionError("Missing idempotency key.")
            return await client.call_tool(name, arguments.copy())

        yield dispatch
