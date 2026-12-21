"""Exercise the MCP client and server through HTTP without a listening socket."""

import asyncio

from gateway import WritePolicy, gateway
from policy import ProjectService
from server import ORIGIN, server

ENDPOINT = ORIGIN + "/mcp"
POLICIES = {"increment": WritePolicy("https://policy.invalid/mcp", "request_key")}


async def demo() -> None:
    service = ProjectService()
    token = service.issue("green", write=True)
    async with server(service) as app, gateway(app, token, ENDPOINT, POLICIES) as dispatch:
        try:
            await dispatch("read_counter", {"book_id": "green"})
        except PermissionError:
            print("read_counter blocked at the client")
        else:
            raise RuntimeError("The gateway forwarded an unlisted tool")
        if service.audit:
            raise RuntimeError("The denied read reached the server")

        async def increment(book: str, expected: str, expected_counts: tuple[int, int]) -> None:
            result = await dispatch("increment", {"book_id": book, "request_key": "one"})
            counts = (service.books["green"].value, service.books["blue"].value)
            print(
                f"{book:5} {result.structured_content['status']:6} green={counts[0]} blue={counts[1]}"
            )
            if result.structured_content["status"] != expected or counts != expected_counts:
                raise RuntimeError("Response or stored counters differ from policy")

        await increment("green", "ok", (1, 0))
        print("Repeat the same request key.")
        await increment("green", "ok", (1, 0))
        await increment("blue", "denied", (1, 0))
        print("Disable and re-enable green. The old grant is now stale.")
        service.books["green"].set_enabled(False)
        service.books["green"].set_enabled(True)
        await increment("green", "denied", (1, 0))
    print("Audit", service.audit)


if __name__ == "__main__":
    asyncio.run(demo())
