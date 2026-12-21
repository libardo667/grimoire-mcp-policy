# Grimoire MCP policy

A runnable extraction of Grimoire’s client gateway and Model Context Protocol server shows who gets to call a tool and what happens on retry.<br>
For engineers deciding which agent requests may cross a service boundary.<br>
From this checkout, run `uv run --frozen python demo.py` with [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer.

The SDK discovers two tools. The gateway allows one write tool at one destination. The server grants this connection access to the green project only. The demo reads the counters directly from the store after each write attempt.

| Request | Decision | Green | Blue |
| --- | --- | ---: | ---: |
| Read green | Client blocks the discovered but unlisted tool | 0 | 0 |
| Increment green | Server allows the write | 1 | 0 |
| Repeat the same request key | Server returns the original receipt | 1 | 0 |
| Increment blue | Server denies access | 1 | 0 |
| Disable and re-enable green, then retry | Server denies the stale grant, even for an existing receipt | 1 | 0 |

## What survives a retry?

The gateway checks that discovery declares a required string field for the request key. That checks the contract. The server implements it. Each increment has a receipt scoped to the connection, project, tool and key. Retrying an earlier increment returns its original value, even after a later increment. Receipts live in memory and disappear at restart.

Run `uv run --frozen python -m unittest -v`. The [tests](test_policy.py) count HTTP requests before and after a client denial, substitute incompatible tool schemas, and compare receipts with the actual counters. In one test the host revokes a credential while the client is sending the request body. The server checks authorization again before dispatch. The test compares the result with a second writer using the same body.

## What came from Grimoire

- [gateway.py](gateway.py) adapts the earlier private `services/mcp_tools.py` client bridge. It retains the exact allowlist, explicit destination and discovery checks for write keys. This slice uses one HTTP endpoint, one discovery page and a simple string field. The original connects to configured subprocesses and supports a wider range of schemas.
- [server.py](server.py) extracts the bearer parser, header and JSON envelope checks, bounded request replay, protocol error filtering and stateless Streamable HTTP setup from the later private `project_mcp_server.py`. The demo uses an asyncio timeout and a fixed test origin.
- [policy.py](policy.py) adapts the schema helper, connection lookup, per-project grant and revision checks from `services/project_mcp.py` and `services/book_policy.py`. Grimoire calls a project a book. Synthetic counters and in-memory receipts replace private records and database operations.
- [demo.py](demo.py) connects these two generations of code for this example. The SDK client uses an in-process ASGI transport at `policy.invalid`. The demo opens no listening socket and generates its own credentials in memory. Dependency installation may need network access.

The server audit records authentication failures and tool decisions using fixed labels. It omits credentials, request IDs, arguments and unrecognized tool names. It does not cover every rejected HTTP request or control third-party debug logging.

This example assumes one event loop and a trusted host. Code with the raw credential can bypass the client gateway. The server still enforces project access. The example omits Grimoire’s owner checks, OAuth flows, durable transactions, rate limiting and real records. It is not a deployable network proxy.

## License

MIT ([`LICENSE`](LICENSE)).
