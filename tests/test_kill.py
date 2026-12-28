import contextlib
import time
from pathlib import Path

from labwipe import remove as remove_module
from labwipe.context import Context
from labwipe.deploy import start_lab
from labwipe.engine import Engine
from labwipe.remove import Selection, remove
from labwipe.state import State
from tests.conftest import make_view
from tests.fake_docker import Fake, Killed
from tests.test_lab import free_port, lab
from tests.test_remove import foreign


def build(root: Path) -> tuple[Fake, Context]:
    fake = Fake()
    engine = Engine(fake)
    facts = engine.facts()
    ctx = Context(
        engine, facts, State(facts.engine_id, root), read_host=make_view,
        sleep=lambda _: None, say=lambda _: None,
    )  # fmt: skip
    return fake, ctx


def snapshot(fake: Fake) -> tuple[set[str], set[str], set[str], set[str]]:
    return (
        set(fake.containers),
        set(fake.networks),
        set(fake.volumes),
        {str(i["Id"]) for i in fake.images.values()},
    )


def test_a_kill_at_every_step_of_start_is_cleaned_by_remove_all(tmp_path: Path) -> None:
    fake, ctx = build(tmp_path / "count")
    foreign(fake)
    before = snapshot(fake)
    port = free_port()
    start_lab(ctx, lab("dvwa"), port)
    steps = len(fake.calls)
    fake.shutdown()
    assert steps > 30
    for step in range(steps):
        fake, ctx = build(tmp_path / f"run{step}")
        foreign(fake)
        before = snapshot(fake)
        fake.kill_at = step
        with contextlib.suppress(Killed):
            start_lab(ctx, lab("dvwa"), free_port())
        fake.restart_process()
        fake.shutdown()
        ctx2 = Context(
            ctx.engine, ctx.facts, State(ctx.facts.engine_id, tmp_path / f"run{step}"),
            read_host=make_view, sleep=lambda _: None, say=lambda _: None,
        )  # fmt: skip
        report = remove(ctx2, Selection(), keep_fetched=False)
        if not report.clean:
            assert all("may still finish" in row for row in report.left), (step, report.left)
            ctx2.now = lambda: time.time() + remove_module.PULL_GRACE + 1
            report = remove(ctx2, Selection(), keep_fetched=False)
        assert report.clean, (step, report.left)
        assert snapshot(fake) == before, step
        assert not ctx2.state.directory.exists(), step
        fake.shutdown()


def test_a_kill_at_every_step_of_remove_is_finished_by_the_next_remove(tmp_path: Path) -> None:
    fake, ctx = build(tmp_path / "count")
    start_lab(ctx, lab("dvwa"), free_port())
    count = len(fake.calls)
    remove(ctx, Selection(), keep_fetched=False)
    steps = len(fake.calls) - count
    fake.shutdown()
    for step in range(steps):
        fake, ctx = build(tmp_path / f"run{step}")
        foreign(fake)
        before = snapshot(fake)
        start_lab(ctx, lab("dvwa"), free_port())
        fake.kill_at = len(fake.calls) + step
        with contextlib.suppress(Killed):
            remove(ctx, Selection(), keep_fetched=False)
        fake.restart_process()
        report = remove(ctx, Selection(), keep_fetched=False)
        assert report.clean, (step, report.left)
        assert snapshot(fake) == before, step
        fake.shutdown()
