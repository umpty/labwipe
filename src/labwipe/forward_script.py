import asyncio
import ipaddress
import os
from functools import partial

LIMIT = 256
CONNECT_WAIT = 5.0
CHUNK = 65536


async def pipe(
    source: asyncio.StreamReader, sink: asyncio.StreamWriter, other: asyncio.StreamWriter
) -> None:
    try:
        while data := await source.read(CHUNK):
            sink.write(data)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()
    except OSError:
        sink.close()
        other.close()


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_allowed(text: str) -> list[Network]:
    return [
        ipaddress.ip_network(item.strip(), strict=False) for item in text.split(",") if item.strip()
    ]


def permitted(peer: str, allowed: list[Network]) -> bool:
    """Only the gateway of the front network and the network of the lab may use the proxy."""
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(address in network for network in allowed)


async def handle(
    gate: asyncio.Semaphore,
    target: tuple[str, int],
    allowed: list[Network],
    client: asyncio.StreamReader,
    reply: asyncio.StreamWriter,
) -> None:
    peer = reply.get_extra_info("peername")
    if not peer or not permitted(str(peer[0]), allowed):
        reply.close()
        return
    async with gate:
        try:
            upstream, back = await asyncio.wait_for(asyncio.open_connection(*target), CONNECT_WAIT)
        except OSError:
            reply.close()
            return
        try:
            await asyncio.gather(pipe(client, back, reply), pipe(upstream, reply, back))
        finally:
            back.close()
            reply.close()


async def serve(specs: list[tuple[int, str, int]], allowed: list[Network]) -> None:
    gate = asyncio.Semaphore(LIMIT)
    servers = [
        await asyncio.start_server(
            partial(handle, gate, (host, port), allowed),
            "0.0.0.0",  # noqa: S104
            listen,
        )
        for listen, host, port in specs
    ]
    await asyncio.gather(*(server.serve_forever() for server in servers))


def parse(text: str) -> list[tuple[int, str, int]]:
    specs = []
    for item in text.split(","):
        listen, host, port = item.split(":")
        specs.append((int(listen), host, int(port)))
    return specs


def main() -> None:
    asyncio.run(
        serve(
            parse(os.environ["LABWIPE_FORWARD"]), parse_allowed(os.environ.get("LABWIPE_ALLOW", ""))
        )
    )


if __name__ == "__main__":
    main()
