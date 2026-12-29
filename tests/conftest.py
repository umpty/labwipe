from collections.abc import Iterator
from pathlib import Path

import pytest

from labwipe import commands, proof
from labwipe.context import Context
from labwipe.engine import Engine
from labwipe.hosts import HostView
from labwipe.state import State
from tests.fake_docker import Fake


def make_view() -> HostView:
    return HostView(("127.0.0.2",), ("127.0.0.3",), ())


@pytest.fixture(autouse=True)
def local_engine(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("DOCKER_HOST", "unix:///fake.sock")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


@pytest.fixture(autouse=True)
def offline_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the loopback address answers, so that no test waits for an address that is not there."""
    real = proof.tcp_state

    def state(address: str, port: int, wait: float = 0.2) -> str:
        return real(address, port, wait) if address == "127.0.0.1" else "refused"

    monkeypatch.setattr(proof, "tcp_state", state)


@pytest.fixture
def fake() -> Iterator[Fake]:
    engine = Fake()
    yield engine
    engine.shutdown()


@pytest.fixture
def ctx(fake: Fake, tmp_path: Path) -> Context:

    engine = Engine(fake)
    facts = engine.facts()
    return Context(
        engine,
        facts,
        State(facts.engine_id, tmp_path / "state"),
        read_host=make_view,
        sleep=lambda _: None,
        say=lambda _: None,
        processes=list,
    )


@pytest.fixture
def engine(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> Fake:
    monkeypatch.setattr(commands, "Engine", lambda: Engine(fake))
    return fake
