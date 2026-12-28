import pytest

from labwipe.engine import Engine, Refused, parse_version, require_usable
from tests.fake_docker import Fake


def test_parses_versions() -> None:
    assert parse_version("28.0.1") == (28, 0)
    assert parse_version("27.3.1-ce") == (27, 3)
    assert parse_version("nonsense") == ()


def test_refuses_an_engine_older_than_28(fake: Fake) -> None:
    fake.version = "27.3.1"
    with pytest.raises(Refused, match="too old"):
        require_usable(Engine(fake))


def test_refuses_an_engine_that_gives_no_version(fake: Fake) -> None:
    fake.version = "unknown"
    with pytest.raises(Refused, match="too old"):
        require_usable(Engine(fake))


def test_accepts_28_and_newer(fake: Fake) -> None:
    for version in ("28.0.0", "28.1.0", "29.0.3"):
        fake.version = version
        assert require_usable(Engine(fake)).arch == "arm64"


def test_refuses_an_engine_on_another_computer(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCKER_HOST", "tcp://10.0.0.5:2375")
    with pytest.raises(Refused, match="on this computer"):
        require_usable(Engine(fake))


def test_reads_the_context_without_a_docker_host(
    fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DOCKER_HOST")
    assert Engine(fake).endpoint_is_local()
