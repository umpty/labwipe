import asyncio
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


async def handle(
    gate: asyncio.Semaphore,
    target: tuple[str, int],
    client: asyncio.StreamReader,
    reply: asyncio.StreamWriter,
) -> None:
    async with gate:
        try:
            upstream, back = await asyncio.wait_for(asyncio.open_connection(*target), CONNECT_WAIT)
        except OSError, TimeoutError:
            reply.close()
            return
        try:
            await asyncio.gather(pipe(client, back, reply), pipe(upstream, reply, back))
        finally:
            back.close()
            reply.close()


async def serve(specs: list[tuple[int, str, int]]) -> None:
    gate = asyncio.Semaphore(LIMIT)
    servers = [
        await asyncio.start_server(partial(handle, gate, (host, port)), "0.0.0.0", listen)  # noqa: S104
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
    asyncio.run(serve(parse(os.environ["LABWIPE_FORWARD"])))


if __name__ == "__main__":
    main()
