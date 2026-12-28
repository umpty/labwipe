import os
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from labwipe import engine as engine_module
from labwipe.context import read_processes
from labwipe.engine import Engine, EngineError, Result, subprocess_runner
from tests.fake_docker import Fake

SCRIPT = Path(sys.executable).with_name("labwipe")


def runner(code: int = 0, out: str = "", err: str = "") -> engine_module.Runner:
    def run(args: Sequence[str], *, stdin: str | None, timeout: float) -> Result:
        del args, stdin, timeout
        return Result(code, out, err)

    return run


def test_a_failing_command_gives_its_first_line_cut_short() -> None:
    long_line = "x" * 500
    with pytest.raises(EngineError) as caught:
        Engine(runner(1, "", f"\n{long_line}\nsecond\n")).call("ps")
    assert str(caught.value) == f"docker ps failed: {'x' * 300}"
    with pytest.raises(EngineError, match="no message"):
        Engine(runner(1)).call("ps")


def test_a_command_that_may_fail_is_given_back_as_it_is() -> None:
    assert Engine(runner(3, "", "e")).call("ps", check=False).code == 3


def test_an_answer_that_is_not_json_is_an_error() -> None:
    with pytest.raises(EngineError, match="not JSON"):
        Engine(runner(0, "no")).json("info")


def test_an_answer_of_the_wrong_shape_is_an_error() -> None:
    with pytest.raises(EngineError, match="unexpected answer"):
        Engine(runner(0, "[1]")).facts()
    with pytest.raises(EngineError, match="unexpected answer"):
        Engine(runner(0, "{}")).inspect("container", ["x"])
    assert Engine(runner(0, "[1, {}]")).inspect("container", ["x"]) == [{}]
    assert Engine(runner(0, "[]")).inspect("container", []) == []


def test_docker_that_is_missing_or_too_slow_is_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(EngineError, match="not installed"):
        subprocess_runner(["ps"], stdin=None, timeout=5)
    shim = tmp_path / "docker"
    shim.write_text("#!/bin/sh\nsleep 30\n")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{tmp_path}:/bin:/usr/bin")
    with pytest.raises(EngineError, match="took longer than 1 s"):
        subprocess_runner(["ps"], stdin=None, timeout=1)


def test_the_environment_of_docker_is_kept_and_hints_are_off(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    shim = tmp_path / "docker"
    shim.write_text('#!/bin/sh\necho "$DOCKER_CLI_HINTS $*"\n')
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert subprocess_runner(["a", "b"], stdin=None, timeout=5) == Result(0, "false a b\n", "")


def test_the_context_decides_when_there_is_no_docker_host(
    fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DOCKER_HOST")
    fake.do_context_inspect = lambda _args: Result(0, "ssh://somebody@elsewhere\n", "")  # type: ignore[method-assign]
    assert Engine(fake).endpoint_is_local() is False


@pytest.mark.parametrize(("signal_number", "code"), [(signal.SIGTERM, 143), (signal.SIGINT, 130)])
def test_a_signal_during_a_slow_docker_ends_labwipe_with_128_plus_the_number(
    tmp_path: Path, signal_number: signal.Signals, code: int
) -> None:
    shim = tmp_path / "docker"
    shim.write_text(f"#!/bin/sh\ntouch {tmp_path}/started\nexec sleep 30\n")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "XDG_STATE_HOME": str(tmp_path / "s"),
    }
    with subprocess.Popen(
        [SCRIPT, "start", "vampi"], env=env, stderr=subprocess.PIPE, text=True
    ) as child:
        deadline = time.monotonic() + 60
        while not (tmp_path / "started").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        child.send_signal(signal_number)
        child.wait(timeout=20)
        assert child.returncode == code
        assert child.stderr is not None
        assert "Traceback" not in child.stderr.read()


def test_the_processes_are_read_with_ps(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert any("python" in row for row in read_processes())
    shim = tmp_path / "ps"
    shim.write_text("#!/bin/sh\nexit 1\n")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(OSError, match="ps failed"):
        read_processes()
    shim.write_text("#!/bin/sh\n/bin/sleep 30\n")
    monkeypatch.setattr("labwipe.context.PS_WAIT", 1)
    monkeypatch.setenv("PATH", f"{tmp_path}:/bin:/usr/bin")
    with pytest.raises(OSError, match="too long"):
        read_processes()
