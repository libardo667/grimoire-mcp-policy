"""Check responses and independently observe changes to the underlying projects."""

import json
import unittest

import httpx2

from demo import ENDPOINT, POLICIES
from gateway import WritePolicy, client_for, gateway
from policy import ProjectService
from server import ORIGIN, server


class PolicyTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.service = ProjectService()
        self.token = self.service.issue("green", write=True)
        self.auth = {"Authorization": f"Bearer {self.token}"}

    def http(self, app):
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url=ORIGIN,
            headers={
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            trust_env=False,
        )

    def counts(self):
        return {key: book.value for key, book in self.service.books.items()}

    async def test_policy_revision_does_not_revive_a_grant(self):
        book = self.service.books["green"]
        async with server(self.service) as app, client_for(app, self.token, ENDPOINT) as client:
            tools = await client.list_tools()
            self.assertEqual({tool.name for tool in tools.tools}, {"read_counter", "increment"})
            result = await client.call_tool("increment", {"book_id": "green", "request_key": "one"})
            self.assertFalse(result.is_error)
            self.assertEqual(self.counts(), {"green": 1, "blue": 0})

            for enabled in (False, True):
                book.set_enabled(enabled)
                for name in ("increment", "read_counter"):
                    args = {"book_id": "green"}
                    if name == "increment":
                        args["request_key"] = "one"
                    denied = await client.call_tool(name, args)
                    self.assertTrue(denied.is_error)
                    self.assertEqual(denied.structured_content, {"status": "denied"})
                self.assertEqual(self.counts(), {"green": 1, "blue": 0})

            renewed = self.service.issue("green", write=True)
            async with server(self.service) as app, client_for(app, renewed, ENDPOINT) as other:
                result = await other.call_tool(
                    "increment", {"book_id": "green", "request_key": "one"}
                )
                self.assertFalse(result.is_error)
            self.assertEqual(self.counts(), {"green": 2, "blue": 0})
            self.assertTrue(
                (
                    await client.call_tool("increment", {"book_id": "green", "request_key": "one"})
                ).is_error
            )
            self.assertEqual(self.counts(), {"green": 2, "blue": 0})

    async def test_issuing_a_writer_does_not_upgrade_a_reader(self):
        reader = self.service.issue("blue", write=False)
        writer = self.service.issue("blue", write=True)
        async with (
            server(self.service) as app,
            client_for(app, reader, ENDPOINT) as r,
            client_for(app, writer, ENDPOINT) as w,
        ):
            self.assertFalse(
                (await w.call_tool("increment", {"book_id": "blue", "request_key": "one"})).is_error
            )
            read = await r.call_tool("read_counter", {"book_id": "blue"})
            self.assertEqual(read.structured_content["data"], {"value": 1})
            self.assertTrue(
                (await r.call_tool("increment", {"book_id": "blue", "request_key": "one"})).is_error
            )
            self.assertTrue(
                (
                    await w.call_tool("increment", {"book_id": "green", "request_key": "one"})
                ).is_error
            )
            self.assertEqual(self.counts(), {"green": 0, "blue": 1})

    async def test_deny_unlisted_tools_and_extra_arguments_without_logging_input(self):
        async with server(self.service) as app, client_for(app, self.token, ENDPOINT) as client:
            for name, args in (
                ("unknown_private_tool", {"book_id": "green"}),
                (
                    "increment",
                    {"book_id": "green", "request_key": "one", "secret": "private-value"},
                ),
                ("increment", {"book_id": "unknown-book", "request_key": "one"}),
            ):
                result = await client.call_tool(name, args)
                self.assertTrue(result.is_error)
                self.assertEqual(result.structured_content, {"status": "denied"})
                self.assertEqual(json.loads(result.content[0].text), {"status": "denied"})
        self.assertEqual(
            self.service.audit,
            [("other", "denied"), ("increment", "denied"), ("increment", "denied")],
        )
        self.assertEqual(self.counts(), {"green": 0, "blue": 0})

    async def test_revoke_after_http_authentication_before_dispatch(self):
        async with server(self.service) as app, self.http(app) as http:
            body = (
                b'{"jsonrpc":"2.0","id":9,"method":"tools/call","params":'
                b'{"name":"increment","arguments":{"book_id":"green","request_key":"one"}}}'
            )
            # Another writer proves this exact body works without priming the
            # first connection's receipt cache.
            other = self.service.issue("green", write=True)
            control = await http.post(
                "/mcp",
                headers={"Authorization": f"Bearer {other}", "Content-Type": "application/json"},
                content=body,
            )
            self.assertFalse(control.json()["result"]["isError"])
            self.assertEqual(self.counts(), {"green": 1, "blue": 0})

            async def revoke_during_upload():
                self.service.revoke(self.token)
                yield body

            result = await http.post(
                "/mcp",
                headers={**self.auth, "Content-Type": "application/json"},
                content=revoke_during_upload(),
            )
            self.assertEqual(result.status_code, 200)
            self.assertTrue(result.json()["result"]["isError"])
            self.assertEqual(
                self.service.audit, [("increment", "allowed"), ("increment", "denied")]
            )
            self.assertEqual(self.counts(), {"green": 1, "blue": 0})
            retry = await http.post("/mcp", headers=self.auth, json={})
            self.assertEqual(retry.status_code, 401)

    async def test_reject_ambiguous_credentials_before_body(self):
        async with server(self.service) as app, self.http(app) as http:

            async def unreadable():
                self.fail("body was read before authorization")
                yield b""

            auth = next(iter(self.auth.items()))
            for headers, status in (
                ([], 401),
                ([("Authorization", "Bearer unknown")], 401),
                ([auth, auth], 400),
                ([auth, ("Origin", "https://another.invalid")], 403),
            ):
                result = await http.post("/mcp", headers=headers, content=unreadable())
                self.assertEqual(result.status_code, status)
            self.assertEqual(self.service.audit, [("authentication", "denied")] * 2)

    async def test_ambiguous_or_unacknowledged_writes_do_nothing(self):
        async with server(self.service) as app, self.http(app) as http:
            headers = {**self.auth, "Content-Type": "application/json"}
            duplicate = (
                '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
                '{"name":"increment","arguments":{"book_id":"blue","book_id":"green","request_key":"one"}}}'
            )
            self.assertEqual(
                (await http.post("/mcp", headers=headers, content=duplicate)).status_code, 400
            )
            notification = json.loads(duplicate)
            del notification["id"]
            self.assertEqual(
                (await http.post("/mcp", headers=headers, json=notification)).status_code, 202
            )
            self.assertEqual(self.counts(), {"green": 0, "blue": 0})

    async def test_invalid_parameters_and_large_bodies_do_not_reach_tools(self):
        async with server(self.service) as app, self.http(app) as http:
            response = await http.post(
                "/mcp",
                headers=self.auth,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "increment", "arguments": "private-value"},
                },
            )
            self.assertNotIn("private-value", response.text)
            self.assertEqual(response.json()["error"]["message"], "Invalid parameters")

            async def too_large():
                yield b" " * (64 * 1024)
                yield b"!"

            oversized = await http.post(
                "/mcp",
                headers={**self.auth, "Content-Type": "application/json"},
                content=too_large(),
            )
            self.assertEqual(oversized.status_code, 413)
            self.assertEqual(self.service.audit, [])
            self.assertEqual(self.counts(), {"green": 0, "blue": 0})

    async def test_server_requires_a_write_key_even_without_the_gateway(self):
        async with server(self.service) as app, client_for(app, self.token, ENDPOINT) as client:
            for args in ({"book_id": "green"}, {"book_id": "green", "request_key": "  "}):
                result = await client.call_tool("increment", args)
                self.assertTrue(result.is_error)
                self.assertEqual(self.counts(), {"green": 0, "blue": 0})
                self.assertEqual(self.service.receipts, {})

    async def test_only_allowlisted_calls_cross_the_transport(self):
        requests = []
        async with server(self.service) as app:

            async def observe(scope, receive, send):
                requests.append(scope["path"])
                await app(scope, receive, send)

            with self.assertRaises(ValueError):
                async with gateway(observe, self.token, "https://other.invalid/mcp", POLICIES):
                    self.fail("unexpected destination")
            self.assertEqual(requests, [])

            async with gateway(observe, self.token, ENDPOINT, POLICIES) as dispatch:
                count = len(requests)
                self.assertGreater(count, 0)
                for name, args in (
                    ("read_counter", {"book_id": "green"}),
                    ("read_counter", {"book_id": "green", "request_key": "one"}),
                    ("increment", {"book_id": "green"}),
                    ("increment", {"book_id": "green", "request_key": "  "}),
                ):
                    with self.assertRaises(PermissionError):
                        await dispatch(name, args)
                    self.assertEqual(len(requests), count)
                for key, expected, actual in (("one", 1, 1), ("two", 2, 2), ("one", 1, 2)):
                    result = await dispatch("increment", {"book_id": "green", "request_key": key})
                    self.assertEqual(result.structured_content["data"], {"value": expected})
                    self.assertEqual(self.counts(), {"green": actual, "blue": 0})
                self.assertEqual(self.service.audit, [("increment", "allowed")] * 3)

    async def test_require_the_key_in_the_discovered_schema(self):
        with self.assertRaises(ValueError):
            WritePolicy("", "request_key")
        with self.assertRaises(ValueError):
            WritePolicy(ENDPOINT, "")

        original = self.service.tools
        for defect in ("missing", "optional", "integer"):
            tools = original()
            write = next(tool for tool in tools if tool["name"] == "increment")
            schema = write["inputSchema"]
            if defect == "missing":
                tools.remove(write)
            if defect == "optional":
                schema["required"].remove("request_key")
            if defect == "integer":
                schema["properties"]["request_key"] = {"type": "integer"}
            self.service.tools = lambda tools=tools: tools
            async with server(self.service) as app:
                try:
                    async with gateway(app, self.token, ENDPOINT, POLICIES):
                        self.fail("Unexpected tool binding")
                except* ValueError as errors:
                    expected = {
                        "missing": "did not advertise",
                        "optional": "must be required",
                        "integer": "must be a string field",
                    }
                    self.assertIn(expected[defect], repr(errors))
        self.assertEqual(self.service.audit, [])
