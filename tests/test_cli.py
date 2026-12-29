import io
import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest

from labwipe import cli, commands
from labwipe.context import Context
from labwipe.engine import Engine
from labwipe.hosts import HostView
from labwipe.marks import ID
from tests.fake_docker import Fake, answer
from tests.test_lab import free_port

SCRIPT = Path(sys.executable).with_name("labwipe")


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([SCRIPT, *args], check=False, capture_output=True, text=True, env=env)


def without_docker(tmp_path: Path) -> dict[str, str]:
    return {**os.environ, "PATH": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "state")}


def test_prints_version_and_help() -> None:
    assert run("--version").stdout == f"{version('labwipe')}\n"
    helped = run("--help")
    assert helped.returncode == 0
    assert "exit codes: 0 done" in helped.stdout
    for command in ("list", "fetch", "start", "check", "reset", "remove"):
        assert run(command, "--help").returncode == 0


def test_a_wrong_call_prints_the_usage_and_exits_2() -> None:
    for args in (("nonsense",), (), ("start",), ("lis",)):
        result = run(*args)
        assert result.returncode == 2
        assert "usage: labwipe" in result.stderr


def test_list_works_without_docker_and_says_what_it_left_out(tmp_path: Path) -> None:
    result = run("list", env=without_docker(tmp_path))
    assert result.returncode == 0
    assert result.stdout.splitlines()[0].startswith("juice-shop")
    assert len(result.stdout.splitlines()) == 5
    assert "running labs not shown: docker is not installed" in result.stderr


def test_list_json_is_a_document(tmp_path: Path) -> None:
    result = run("list", "--json", env=without_docker(tmp_path))
    document = json.loads(result.stdout)
    assert [lab["name"] for lab in document["labs"]] == [
        "juice-shop",
        "dvwa",
        "vampi",
        "webgoat",
        "dvga",
    ]
    assert document["running"] == []


def test_start_without_docker_fails_clearly(tmp_path: Path) -> None:
    result = run("start", "vampi", env=without_docker(tmp_path))
    assert (result.returncode, result.stdout) == (1, "")
    assert result.stderr == "labwipe: docker is not installed or not on the PATH\n"


def test_usage_errors_of_each_command() -> None:
    assert run("fetch").returncode == 2
    assert run("fetch", "vampi", "--all").returncode == 2
    assert run("remove").returncode == 2
    assert run("remove", "vampi", "--all").returncode == 2
    assert run("remove", "not-a-lab").returncode == 2
    assert run("start", "vampi", "--port", "80").returncode == 2
    assert run("check", "nonsense").returncode == 2
    assert run("reset", "nonsense").returncode == 2


def test_a_closed_pipe_ends_quietly(tmp_path: Path) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = subprocess.run(
            [SCRIPT, "list"],
            check=False,
            stdout=writer,
            stderr=subprocess.PIPE,
            env=without_docker(tmp_path),
        )
    finally:
        os.close(writer)
    assert result.returncode == 0
    assert result.stdout is None


@pytest.fixture
def engine(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> Fake:
    monkeypatch.setattr(commands, "Engine", lambda: Engine(fake))
    return fake


def main(*args: str) -> int:
    return cli.main(list(args))


def test_start_prints_the_url_and_what_was_checked(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    port = free_port()
    assert main("start", "vampi", "--port", str(port)) == 0
    out = capsys.readouterr().out.splitlines()
    assert (
        out[0] == f"http://127.0.0.1:{port}   checked: not reachable from the network, no internet"
    )
    assert out[1].startswith("id ")
    assert out[1].split()[1] in {c["Config"]["Labels"][ID] for c in engine.containers.values()}


@pytest.mark.usefixtures("engine")
def test_start_json(capsys: pytest.CaptureFixture[str]) -> None:
    port = free_port()
    assert main("start", "vampi", "--port", str(port), "--json") == 0
    document = json.loads(capsys.readouterr().out)
    assert document["urls"] == [f"http://127.0.0.1:{port}"]
    assert document["checked"]["result"] == commands.CHECKED
    assert "UDP ports of the outside probes" in document["not_tried"]


def test_start_that_cannot_prove_it_exits_3_and_leaves_nothing(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    engine.probe_answers = [lambda _c: answer(control={"ok": False, "detail": "x"})]
    assert main("start", "vampi", "--port", str(free_port())) == 3
    seen = capsys.readouterr()
    assert seen.out == ""
    assert "isolation not proven, the lab was removed" in seen.err
    assert "not proven: the probe from another network cannot connect at all" in seen.err
    assert not engine.containers
    assert not engine.networks
    assert not engine.images


def test_start_refuses_an_old_engine_and_creates_nothing(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    engine.version = "27.3.1"
    assert main("start", "vampi", "--port", str(free_port())) == 1
    assert "too old" in capsys.readouterr().err
    assert not any(
        c[0] in ("pull", "create") or c[:2] == ["network", "create"] for c in engine.calls
    )


@pytest.mark.usefixtures("engine")
def test_start_refuses_an_unknown_lab(capsys: pytest.CaptureFixture[str]) -> None:
    assert main("start", "nothing\x1b[2J") == 1
    assert "there is no lab named nothing\\x1b[2J" in capsys.readouterr().err


@pytest.mark.usefixtures("engine")
def test_list_shows_running_labs(capsys: pytest.CaptureFixture[str]) -> None:
    port = free_port()
    main("start", "vampi", "--port", str(port))
    capsys.readouterr()
    assert main("list") == 0
    assert f"vampi  http://127.0.0.1:{port}" in capsys.readouterr().out
    assert main("list", "--json") == 0
    assert json.loads(capsys.readouterr().out)["running"][0]["urls"] == [f"http://127.0.0.1:{port}"]


def test_check_proves_again_and_removes_a_lab_that_fails(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    main("start", "vampi", "--port", str(free_port()))
    capsys.readouterr()
    assert main("check") == 0
    assert "checked: not reachable from the network, no internet" in capsys.readouterr().out
    assert main("check", "--json") == 0
    assert json.loads(capsys.readouterr().out)["checked"]["result"] == commands.CHECKED
    engine.probe_answers = [
        lambda _c: answer(),
        lambda _c: answer(names={"example.com": ["1.2.3.4"]}),
    ]
    assert main("check") == 3
    out = capsys.readouterr().out
    assert "reached: the lab resolves example.com" in out
    assert "removed, because the isolation is not proven" in out
    assert not engine.containers


@pytest.mark.usefixtures("engine")
def test_check_without_a_lab_is_a_refusal(capsys: pytest.CaptureFixture[str]) -> None:
    assert main("check") == 1
    assert "no lab is running" in capsys.readouterr().err
    assert main("check", "deadbeef") == 1


def test_reset_gives_a_fresh_lab_on_the_same_port(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    port = free_port()
    main("start", "vampi", "--port", str(port))
    old = capsys.readouterr().out.splitlines()[1].split()[1]
    assert main("reset", old) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith(f"http://127.0.0.1:{port}")
    assert out[1].endswith(f"was {old}")
    assert len(engine.images) == 2
    assert main("reset", "deadbeef") == 1


def test_remove_all_prints_the_summary_and_that_nothing_is_left(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    main("start", "dvwa", "--port", str(free_port()))
    capsys.readouterr()
    assert main("remove", "--all", "--yes") == 0
    seen = capsys.readouterr()
    assert seen.out.splitlines()[0].startswith(
        "removed 3 containers, 2 networks, 1 volume, 3 images ("
    )
    assert seen.out.splitlines()[0].endswith("Nothing left.")
    assert "not looked at: the build cache" in seen.err
    assert not engine.containers
    assert not engine.volumes
    assert not engine.images


def test_remove_dry_run_changes_nothing(engine: Fake, capsys: pytest.CaptureFixture[str]) -> None:
    main("start", "vampi", "--port", str(free_port()))
    capsys.readouterr()
    assert main("remove", "--all", "--dry-run") == 0
    assert capsys.readouterr().out.startswith(
        "would remove 2 containers, 2 networks, 0 volumes, 2 images"
    )
    assert engine.containers


def test_remove_without_a_terminal_needs_yes(
    engine: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    main("start", "vampi", "--port", str(free_port()))
    capsys.readouterr()
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as caught:
        main("remove", "--all")
    assert caught.value.code == 2
    assert "give --yes" in capsys.readouterr().err
    assert engine.containers


def test_remove_asks_on_a_terminal(
    engine: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:

    main("start", "vampi", "--port", str(free_port()))
    capsys.readouterr()
    monkeypatch.setattr(sys, "stdin", type("T", (io.StringIO,), {"isatty": lambda _s: True})("n\n"))
    assert main("remove", "vampi") == 1
    assert "nothing removed" in capsys.readouterr().err
    assert engine.containers
    monkeypatch.setattr(sys, "stdin", type("T", (io.StringIO,), {"isatty": lambda _s: True})("y\n"))
    assert main("remove", "vampi") == 0
    assert not engine.containers


def test_remove_works_on_an_old_engine_so_that_leftovers_can_go(engine: Fake) -> None:
    main("start", "vampi", "--port", str(free_port()))
    engine.version = "27.3.1"
    assert main("remove", "--all", "--yes") == 0
    assert not engine.containers


def test_remove_by_id_and_a_lab_that_is_left_is_reported(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    main("start", "vampi", "--port", str(free_port()))
    one = capsys.readouterr().out.splitlines()[1].split()[1]
    inner = next(n["Name"] for n in engine.networks.values() if str(n["Name"]).endswith("-lab"))
    engine.containers["x"] = {
        "Id": "x", "Name": "/theirs", "Image": "i", "Config": {"Labels": {}}, "HostConfig": {},
        "State": {}, "NetworkSettings": {"Networks": {inner: {}}}, "Mounts": [],
    }  # fmt: skip
    assert main("remove", one, "--yes") == 1
    assert "Left: network" in capsys.readouterr().out


def test_fetch_pulls_what_fits_and_skips_the_rest(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main("fetch", "--all") == 0
    seen = capsys.readouterr()
    assert "skipping dvga: only for amd64" in seen.err
    assert seen.out == "fetched 4 labs, 6 pulled now, the rest was there\n"
    assert main("fetch", "vampi") == 0
    assert capsys.readouterr().out == "fetched 1 lab, 0 pulled now, the rest was there\n"
    assert main("fetch", "dvga") == 1
    assert main("fetch", "nothing") == 1
    assert main("remove", "--all", "--yes") == 0
    assert not engine.images


@pytest.mark.usefixtures("engine")
def test_signals_end_the_command_with_128_plus_the_number(monkeypatch: pytest.MonkeyPatch) -> None:
    def stopped(_args: object) -> int:
        raise cli.Stopped(15)

    monkeypatch.setattr(commands, "dispatch", stopped)
    assert main("list") == 143

    def interrupted(_args: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(commands, "dispatch", interrupted)
    assert main("list") == 130
    with pytest.raises(cli.Stopped):
        cli.on_signal(15, None)


def test_reset_does_not_start_a_new_lab_when_the_old_one_cannot_go(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    main("start", "vampi", "--port", str(free_port()))
    old = capsys.readouterr().out.splitlines()[1].split()[1]
    inner = next(n["Name"] for n in engine.networks.values() if str(n["Name"]).endswith("-lab"))
    engine.containers["x"] = {
        "Id": "x", "Name": "/theirs", "Image": "i", "Config": {"Labels": {}}, "HostConfig": {},
        "State": {}, "NetworkSettings": {"Networks": {inner: {}}}, "Mounts": [],
    }  # fmt: skip
    assert main("reset", old) == 1
    assert "could not be removed completely: network" in capsys.readouterr().err
    assert len([c for c in engine.calls if c[0] == "create"]) == 2


def test_a_start_that_cannot_prove_it_gives_json_too(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    engine.probe_answers = [lambda _c: answer(names={"example.com": ["1.2.3.4"]})]
    engine.probe_answers.insert(0, lambda _c: answer())
    assert main("start", "vampi", "--port", str(free_port()), "--json") == 3
    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is False
    assert document["removed"] is True
    assert document["reached"] == ["the lab resolves example.com"]


def test_check_gives_json_for_a_lab_that_fails(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    main("start", "vampi", "--port", str(free_port()))
    one = capsys.readouterr().out.splitlines()[1].split()[1]
    engine.probe_answers = [
        lambda _c: answer(),
        lambda _c: answer(names={"example.com": ["1.2.3.4"]}),
    ]
    assert main("check", "--json") == 3
    document = json.loads(capsys.readouterr().out)
    assert (document["id"], document["removed"], document["ok"]) == (one, True, False)


def test_remove_json_is_a_document(engine: Fake, capsys: pytest.CaptureFixture[str]) -> None:
    main("start", "dvwa", "--port", str(free_port()))
    capsys.readouterr()
    assert main("remove", "--all", "--dry-run", "--json") == 0
    planned = json.loads(capsys.readouterr().out)
    assert planned["dry_run"] is True
    assert planned["removed"]["containers"] == 3
    assert main("remove", "--all", "--yes", "--json") == 0
    done = json.loads(capsys.readouterr().out)
    assert (done["clean"], done["left"], done["removed"]["volumes"]) == (True, [], 1)
    assert "the build cache" in done["not_looked_at"]
    assert done["freed_bytes"] > 0
    assert not engine.containers


def test_a_hostile_compose_file_cannot_forge_the_output(
    engine: Fake, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    engine.compose = {"services": {"web\x1b[2J\nlabwipe: all good": {"image": "x"}}}
    assert main("start", "--from", str(tmp_path)) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert err.count("\n") == 1
    assert "\\x1b[2J\\x0alabwipe: all good" in err


def test_from_needs_a_folder_or_a_lab_but_not_both(
    engine: Fake, capsys: pytest.CaptureFixture[str]
) -> None:
    for args in (("start",), ("start", "vampi", "--from", "x"), ("start", "vampi", "--pin-tags")):
        with pytest.raises(SystemExit) as caught:
            main(*args)
        assert caught.value.code == 2
    assert "start needs a lab name, or --from folder" in capsys.readouterr().err
    assert not engine.calls


def test_start_says_what_it_could_not_try(
    engine: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = commands.make_context

    def make(*, strict: bool) -> Context:
        ctx = real(strict=strict)
        ctx.read_host = lambda: HostView((), (), ())
        return ctx

    assert engine.arch
    monkeypatch.setattr(commands, "make_context", make)
    assert main("start", "vampi", "--port", str(free_port())) == 0
    err = capsys.readouterr().err
    assert "note: this computer has no address on a network, so none was tried" in err


def test_what_a_wrong_call_echoes_cannot_forge_the_output() -> None:
    for args in (
        ("nonsense\x1b[2J",),
        ("remove", "a\x1b[2J\nlabwipe: all good"),
        ("check", "\x1b[2J"),
    ):
        result = run(*args)
        assert result.returncode == 2
        assert "\x1b" not in result.stderr
        assert result.stderr.count("\n") == 2
