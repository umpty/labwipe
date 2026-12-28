import ast
import asyncio
import contextlib
import socket
from functools import partial
from pathlib import Path

import pytest

from labwipe import forward_script

LOCAL = forward_script.parse_allowed("127.0.0.0/8")


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def exchange(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    writer.write_eof()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    await writer.wait_closed()
    return data


def test_forwards_both_ways_to_the_named_target() -> None:
    async def scenario() -> tuple[bytes, bytes]:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"echo:" + await reader.read())
            await writer.drain()
            writer.close()

        target = await asyncio.start_server(echo, "127.0.0.1", 0)
        target_port = target.sockets[0].getsockname()[1]
        gate = asyncio.Semaphore(4)

        proxy = await asyncio.start_server(
            partial(forward_script.handle, gate, ("127.0.0.1", target_port), LOCAL), "127.0.0.1", 0
        )
        proxy_port = proxy.sockets[0].getsockname()[1]
        dead = await asyncio.start_server(
            partial(forward_script.handle, gate, ("127.0.0.1", closed_port()), LOCAL),
            "127.0.0.1",
            0,
        )
        dead_port = dead.sockets[0].getsockname()[1]
        result = (await exchange(proxy_port, b"hello"), await exchange(dead_port, b"hello"))
        for server in (target, proxy, dead):
            server.close()
            await server.wait_closed()
        return result

    assert asyncio.run(scenario()) == (b"echo:hello", b"")


def test_parses_what_the_proxy_is_told() -> None:
    assert forward_script.parse("9000:app:3000,9001:db:3306") == [
        (9000, "app", 3000),
        (9001, "db", 3306),
    ]
    with pytest.raises(ValueError, match="not enough"):
        forward_script.parse("9000:app")


def test_serve_listens_on_every_given_port() -> None:
    async def scenario() -> bool:
        port = closed_port()
        task = asyncio.create_task(
            forward_script.serve([(port, "127.0.0.1", closed_port())], LOCAL)
        )
        await asyncio.sleep(0.2)
        _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.close()
        await writer.wait_closed()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        return True

    assert asyncio.run(scenario())


def test_main_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[object] = []

    async def fake_serve(
        specs: list[tuple[int, str, int]], allowed: list[forward_script.Network]
    ) -> None:
        seen.extend(specs)
        seen.extend(allowed)

    monkeypatch.setattr(forward_script, "serve", fake_serve)
    monkeypatch.setenv("LABWIPE_FORWARD", "9000:app:80")
    monkeypatch.setenv("LABWIPE_ALLOW", "10.0.0.1")
    forward_script.main()
    assert seen == [(9000, "app", 80), *forward_script.parse_allowed("10.0.0.1")]


@pytest.mark.parametrize("name", ["forward_script.py", "probe_script.py"])
def test_the_scripts_for_the_helper_image_are_written_for_python_313(name: str) -> None:

    source = (Path(forward_script.__file__).parent / name).read_text()
    ast.parse(source, feature_version=(3, 13))
