"""In-process Streamable HTTP boundary adapted from Grimoire's project MCP server."""

import asyncio
import json
import re
from contextlib import asynccontextmanager
from typing import Any

from mcp import types
from mcp.server import Server, ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import Message, Receive, Scope, Send

from policy import TOOLS, ProjectService

HOST = "policy.invalid"
ORIGIN = "https://" + HOST
MAX_REQUEST_BYTES = 64 * 1024
PROTOCOL_VERSIONS = frozenset({"2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"})
RPC_METHODS = frozenset({"initialize", "server/discover", "ping", "tools/list", "tools/call"})
_SAFE_ERRORS = {
    -32700: "Parse error",
    -32600: "Invalid request",
    -32601: "Method not found",
    -32602: "Invalid parameters",
    -32603: "Internal error",
    -32001: "Credential no longer authorized",
}
_BEARER = re.compile(r"Bearer ([A-Za-z0-9._~+/-]{1,512}={0,2})", re.IGNORECASE)


def _rpc_error(code: int, *, request_id: Any = None, status: int = 400) -> JSONResponse:
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": _SAFE_ERRORS[code]},
        },
        status_code=status,
    )


def _token(headers: Headers) -> str | None:
    match = _BEARER.fullmatch(headers.get("authorization", ""))
    return match.group(1) if match else None


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _nonfinite(_value: str) -> None:
    raise ValueError("Non-finite JSON number")


class _Boundary:
    """Authenticate requests before reading the body. Never record header values."""

    def __init__(self, manager: StreamableHTTPSessionManager, service: ProjectService):
        self.manager = manager
        self.service = service

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers = Headers(scope=scope)
        for key in (
            "host",
            "origin",
            "authorization",
            "content-length",
            "content-type",
            "mcp-protocol-version",
        ):
            if len(headers.getlist(key)) > 1:
                return await Response(status_code=400)(scope, receive, send)
        if headers.get("host") != HOST or headers.get("origin", ORIGIN) != ORIGIN:
            return await Response(status_code=403)(scope, receive, send)
        token = _token(headers)
        if token is None or self.service.authenticate(token) is None:
            self.service.audit.append(("authentication", "denied"))
            return await Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})(
                scope, receive, send
            )
        if scope["path"] != "/mcp" or scope.get("query_string"):
            return await Response(status_code=404)(scope, receive, send)
        if scope["method"] != "POST":
            return await Response(status_code=405, headers={"Allow": "POST"})(scope, receive, send)

        async def respond(response: Response) -> None:
            await response(scope, receive, send)

        if headers.get("mcp-protocol-version", "2025-03-26") not in PROTOCOL_VERSIONS:
            await respond(_rpc_error(-32600))
            return
        if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            await respond(Response("Content-Type must be application/json", status_code=415))
            return
        length = headers.get("content-length")
        if length is not None:
            if not length.isascii() or not length.isdecimal():
                await respond(_rpc_error(-32600))
                return
            if len(length) > 10 or int(length) > MAX_REQUEST_BYTES:
                await respond(Response("Request too large", status_code=413))
                return
        body = bytearray()
        try:
            async with asyncio.timeout(10):
                while True:
                    part = await receive()
                    if part["type"] == "http.disconnect":
                        return
                    chunk = part.get("body", b"")
                    if len(body) + len(chunk) > MAX_REQUEST_BYTES:
                        await respond(Response("Request too large", status_code=413))
                        return
                    body.extend(chunk)
                    if not part.get("more_body", False):
                        break
        except TimeoutError:
            await respond(Response("Request body timeout", status_code=408))
            return
        try:
            data = json.loads(body, object_pairs_hook=_strict_object, parse_constant=_nonfinite)
        except (ValueError, RecursionError):
            await respond(_rpc_error(-32700))
            return
        if not isinstance(data, dict) or data.get("jsonrpc") != "2.0":
            await respond(_rpc_error(-32600))
            return
        # Validate only the wire envelope here; the SDK owns protocol/parameter validation.
        request_id = data.get("id")
        if "id" in data and (
            isinstance(request_id, bool)
            or not isinstance(request_id, (str, int))
            or (isinstance(request_id, str) and len(request_id) > 128)
        ):
            await respond(_rpc_error(-32600))
            return
        if "method" not in data:
            # This stateless server never sends requests, so no client response is expected.
            await respond(_rpc_error(-32600))
            return
        if not isinstance(data["method"], str) or not isinstance(data.get("params", {}), dict):
            await respond(_rpc_error(-32600, request_id=request_id))
            return
        if "id" not in data:
            # No back-channel or long-running work: notifications have no side effects.
            await respond(Response(status_code=202))
            return
        if data["method"] not in RPC_METHODS:
            await respond(_rpc_error(-32601, request_id=request_id, status=200))
            return

        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        # The SDK's parser errors may contain input values. Buffer its single JSON
        # response and replace only protocol errors; tool results retain their envelope.
        start: Message | None = None
        response_body = bytearray()

        async def safe_send(message: Message) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] == "http.response.body":
                response_body.extend(message.get("body", b""))
                if message.get("more_body", False):
                    return
                assert start is not None
                try:
                    payload = json.loads(response_body)
                except ValueError:
                    payload = None
                if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
                    code = payload["error"].get("code")
                    if code not in _SAFE_ERRORS:
                        code = -32603
                    payload["error"] = {"code": code, "message": _SAFE_ERRORS[code]}
                    response_body[:] = json.dumps(payload, separators=(",", ":")).encode()
                start = dict(start)
                start["headers"] = [
                    (key, value)
                    for key, value in start.get("headers", [])
                    if key.lower() != b"content-length"
                ] + [(b"content-length", str(len(response_body)).encode())]
                await send(start)
                await send({"type": "http.response.body", "body": bytes(response_body)})

        await self.manager.handle_request(scope, replay, safe_send)


@asynccontextmanager
async def server(service: ProjectService):
    async def list_tools(_context: ServerRequestContext, params) -> types.ListToolsResult:
        if params is not None and params.cursor is not None:
            raise MCPError(code=-32602, message="Invalid parameters")
        return types.ListToolsResult(
            tools=[types.Tool.model_validate(tool) for tool in service.tools()]
        )

    async def call_tool(
        context: ServerRequestContext, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        if not isinstance(context.request, Request):
            raise MCPError(code=-32001, message="Credential no longer authorized")
        token = _token(context.request.headers)
        label = params.name if params.name in TOOLS else "other"
        try:
            if token is None:
                raise PermissionError
            # Reauthenticate at dispatch, even if discovery or the HTTP guard succeeded.
            data = service.call(token, params.name, params.arguments or {})
        except PermissionError:
            service.audit.append((label, "denied"))
            payload = {"status": "denied"}
        else:
            service.audit.append((label, "allowed"))
            payload = {"status": "ok", "data": data}
        return types.CallToolResult(
            is_error=payload["status"] != "ok",
            content=[types.TextContent(type="text", text=json.dumps(payload))],
            structured_content=payload,
        )

    manager = StreamableHTTPSessionManager(
        Server("project-policy", version="0.1.0", on_list_tools=list_tools, on_call_tool=call_tool),
        stateless=True,
        json_response=True,
        max_request_body_size=MAX_REQUEST_BYTES,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[HOST],
            allowed_origins=[ORIGIN],
        ),
    )
    async with manager.run():
        yield _Boundary(manager, service)
