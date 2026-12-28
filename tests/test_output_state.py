import json
import subprocess
import sys
from pathlib import Path

import pytest

from labwipe import output
from labwipe.engine import EngineError
from labwipe.state import Baseline, Pulled, State, state_root


def test_control_characters_are_written_out() -> None:
    assert output.safe("a\nb\x1b[31mred\x00\u202e\\") == "a\\x0ab\\x1b[31mred\\x00\\u202e\\\\"
    assert output.safe("plain text, with Ünicode") == "plain text, with Ünicode"


def test_sizes() -> None:
    assert output.size(119_000_000) == "119 MB"
    assert output.size(1_200_000_000) == "1.2 GB"


def test_a_document_is_one_line_of_json(capsys: pytest.CaptureFixture[str]) -> None:
    output.document({"b": 1, "a": "x\ny"})
    assert capsys.readouterr().out == '{"a": "x\\ny", "b": 1}\n'


def test_lines_and_notes(capsys: pytest.CaptureFixture[str]) -> None:
    output.lines(["a", "b\x07"])
    output.note("n\x1b")
    seen = capsys.readouterr()
    assert (seen.out, seen.err) == ("a\nb\\x07\n", "n\\x1b\n")


def test_state_root_follows_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert state_root() == tmp_path / "labwipe"
    monkeypatch.setenv("XDG_STATE_HOME", "relative")
    assert state_root().is_absolute()
    monkeypatch.delenv("XDG_STATE_HOME")
    assert state_root().name == "labwipe"


def test_the_record_of_images_round_trips_and_is_private(tmp_path: Path) -> None:
    state = State("engine-1", tmp_path)
    state.save_pulled([Pulled("a@sha256:" + "0" * 64, "fetch", 5)])
    assert state.pulled() == [Pulled("a@sha256:" + "0" * 64, "fetch", 5)]
    assert state.images_file.stat().st_mode & 0o777 == 0o600
    assert state.directory.stat().st_mode & 0o777 == 0o700
    state.save_pulled([])
    assert state.pulled() == []


def test_engines_have_their_own_state(tmp_path: Path) -> None:
    assert State("a", tmp_path).directory != State("b", tmp_path).directory


def test_the_baseline_round_trips(tmp_path: Path) -> None:
    state = State("e", tmp_path)
    assert state.baseline() is None
    baseline = Baseline(frozenset({"c"}), frozenset({"n"}), frozenset({"v"}), frozenset({"i"}))
    state.save_baseline(baseline)
    assert state.baseline() == baseline
    state.forget_baseline()
    assert state.baseline() is None


def test_a_damaged_file_is_reported_not_guessed(tmp_path: Path) -> None:
    state = State("e", tmp_path)
    state.save_pulled([Pulled("x", "start", 1)])
    state.images_file.write_text("{")
    with pytest.raises(EngineError, match="cannot be read"):
        state.pulled()
    state.baseline_file.write_text(json.dumps({"containers": []}))
    assert state.baseline() is None
    state.images_file.write_text('{"a": 1}')
    assert state.pulled() == []


def test_a_failed_write_leaves_no_partial_file(tmp_path: Path) -> None:
    state = State("e", tmp_path)
    with pytest.raises(TypeError):
        state._write(state.images_file, {1, 2})
    assert list(state.directory.iterdir()) == []


def test_a_second_labwipe_on_the_same_engine_is_refused(tmp_path: Path) -> None:
    state = State("e", tmp_path)
    with (
        state.locked(),
        pytest.raises(EngineError, match="another labwipe"),
        State("e", tmp_path).locked(),
    ):
        pass


def test_the_lock_is_free_when_the_holder_is_killed(tmp_path: Path) -> None:
    code = (
        "import sys, time; from pathlib import Path; from labwipe.state import State\n"
        "s = State('e', Path(sys.argv[1]))\n"
        "with s.locked():\n    print('locked', flush=True); time.sleep(60)\n"
    )
    with subprocess.Popen(
        [sys.executable, "-I", "-c", code, str(tmp_path)], stdout=subprocess.PIPE, text=True
    ) as holder:
        assert holder.stdout is not None
        assert holder.stdout.readline() == "locked\n"
        with pytest.raises(EngineError, match="another labwipe"), State("e", tmp_path).locked():
            pass
        holder.kill()
    with State("e", tmp_path).locked():
        pass


def test_tidy_removes_the_directory_only_when_empty(tmp_path: Path) -> None:
    state = State("e", tmp_path)
    state.save_pulled([Pulled("x", "start", 1)])
    state.tidy()
    assert state.directory.exists()
    state.save_pulled([])
    state.tidy()
    assert not state.directory.exists()


def test_the_lock_leaves_no_trace_when_nothing_is_kept(tmp_path: Path) -> None:
    state = State("e", tmp_path / "root")
    with state.locked():
        assert (state.directory / "lock").exists()
    assert not (tmp_path / "root").exists()
    with state.locked():
        state.save_pulled([Pulled("x", "start", 1)])
    assert state.images_file.exists()
    assert not (state.directory / "lock").exists() or state.images_file.exists()
