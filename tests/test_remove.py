import pytest

from labwipe import catalog, marks
from labwipe import remove as remove_module
from labwipe.context import Context
from labwipe.deploy import start_lab
from labwipe.engine import EngineError, Result, labels_of
from labwipe.images import ensure_image
from labwipe.remove import Found, Report, Selection, gather, remove, remove_instance, remove_objects
from labwipe.state import Baseline, Pulled
from tests.fake_docker import Fake
from tests.test_lab import free_port, lab, leftovers

EMPTY = {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def foreign(fake: Fake) -> dict[str, str]:
    """Things that are not labwipe's, some with names and labels that look like its own."""
    fake.add_image("alpine@sha256:" + "a" * 64)
    ids = {}
    for name, labels in (
        ("labwipe-deadbeef-app", {}),
        ("labwipe-cafe0001-proxy", {"org.umpty.labwipe": "1"}),
        ("labwipe-12345678-app", {"org.umpty.labwipe": "1", "org.umpty.labwipe.id": "nothex!!"}),
        ("mine", {"org.umpty.labwipe.id": "deadbeef"}),
    ):
        ident = fake.make_id()
        fake.containers[ident] = {
            "Id": ident, "Name": "/" + name, "Image": "sha256:foreign",
            "Config": {"Labels": labels}, "HostConfig": {}, "State": {"Running": True},
            "NetworkSettings": {"Networks": {}}, "Mounts": [],
        }  # fmt: skip
        ids[name] = ident
    fake.volumes["labwipe-deadbeef-v0"] = {"Name": "labwipe-deadbeef-v0", "Labels": {}}
    fake.volumes["data"] = {"Name": "data", "Labels": {"org.umpty.labwipe.id": "deadbeef"}}
    nid = fake.make_id()
    fake.networks[nid] = {
        "Id": nid,
        "Name": "labwipe-deadbeef-lab",
        "Labels": {},
        "Internal": False,
    }
    return ids


def test_remove_all_touches_nothing_that_is_not_ours(ctx: Context, fake: Fake) -> None:
    before = foreign(fake)
    start_lab(ctx, lab("dvwa"), free_port())
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.clean
    assert set(fake.containers) == set(before.values())
    assert set(fake.volumes) == {"labwipe-deadbeef-v0", "data"}
    assert [n["Name"] for n in fake.networks.values()] == ["labwipe-deadbeef-lab"]
    assert list(fake.images) == ["alpine@sha256:" + "a" * 64]
    assert not any(
        "labwipe-deadbeef" in " ".join(c) and c[0] != "container"
        for c in fake.calls
        if "rm" in c[:2]
    )


def test_a_name_like_ours_is_never_enough(ctx: Context, fake: Fake) -> None:
    foreign(fake)
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.counts == {"container": 0, "network": 0, "volume": 0, "image": 0}
    assert not any(c[:2] == ["container", "rm"] for c in fake.calls)


def test_never_prunes_and_never_forces_an_image(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("vampi"), free_port())
    remove(ctx, Selection(), keep_fetched=False)
    words = {word for call in fake.calls for word in call}
    assert "prune" not in words
    assert not any(c[:2] == ["image", "rm"] and "--force" in c for c in fake.calls)


def test_one_lab_goes_and_the_other_stays(ctx: Context, fake: Fake) -> None:
    first = start_lab(ctx, lab("vampi"), free_port())
    second = start_lab(ctx, lab("vampi"), free_port())
    report = remove(ctx, Selection(instance=first.instance), keep_fetched=True)
    assert report.clean
    assert {labels["Config"]["Labels"][marks.ID] for labels in fake.containers.values()} == {
        second.instance
    }
    assert len(fake.images) == 2


def test_an_image_in_use_by_another_lab_stays_until_the_last_one_goes(
    ctx: Context, fake: Fake
) -> None:
    first = start_lab(ctx, lab("vampi"), free_port())
    second = start_lab(ctx, lab("vampi"), free_port())
    report = remove(ctx, Selection(instance=first.instance), keep_fetched=True)
    assert any("used by another container" in row for row in report.kept)
    assert report.counts["image"] == 0
    assert report.clean
    last = remove(ctx, Selection(instance=second.instance), keep_fetched=True)
    assert last.counts["image"] == 2
    assert leftovers(fake) == EMPTY


def test_remove_by_lab_name_leaves_other_labs(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("vampi"), free_port())
    other = start_lab(ctx, lab("juice-shop"), free_port())
    remove(ctx, Selection(lab="vampi"), keep_fetched=True)
    assert {c["Config"]["Labels"][marks.LAB] for c in fake.containers.values()} == {"juice-shop"}
    assert other.lab == "juice-shop"


def test_fetched_images_survive_one_lab_and_go_with_all(ctx: Context, fake: Fake) -> None:

    for ref in (catalog.HELPER, lab("vampi").services[0].image):
        assert ensure_image(ctx, ref, "fetch")
    started = start_lab(ctx, lab("vampi"), free_port())
    remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert len(fake.images) == 2
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.counts["image"] == 2
    assert leftovers(fake) == EMPTY


def test_an_image_used_by_a_container_of_somebody_else_is_kept(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    helper_id = str(fake.images[catalog.HELPER]["Id"])
    ident = fake.make_id()
    fake.containers[ident] = {
        "Id": ident, "Name": "/theirs", "Image": helper_id, "Config": {"Labels": {}},
        "HostConfig": {}, "State": {"Running": True},
        "NetworkSettings": {"Networks": {}}, "Mounts": [],
    }  # fmt: skip
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert catalog.HELPER in fake.images
    assert any("python is used by another container" in row for row in report.kept)
    assert "theirs" in {str(c["Name"]).lstrip("/") for c in fake.containers.values()}


def test_an_object_that_lost_its_labels_is_not_removed(ctx: Context, fake: Fake) -> None:

    start_lab(ctx, lab("vampi"), free_port())
    found = gather(ctx, Selection(), keep_fetched=True)
    victim = found.objects["container"][0]
    fake.containers[str(victim["Id"])]["Config"]["Labels"] = {}
    report = Report()
    remove_objects(
        ctx, Found({"container": [victim], "network": [], "volume": []}, []), Selection(), report
    )
    assert str(victim["Id"]) in fake.containers
    assert "no longer has the labels" in report.kept[0]


def test_a_network_that_cannot_go_is_reported_as_left(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    inner = next(n["Name"] for n in fake.networks.values() if str(n["Name"]).endswith("-lab"))
    ident = fake.make_id()
    fake.containers[ident] = {
        "Id": ident, "Name": "/theirs", "Image": "x", "Config": {"Labels": {}}, "HostConfig": {},
        "State": {"Running": True}, "NetworkSettings": {"Networks": {inner: {}}}, "Mounts": [],
    }  # fmt: skip
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert not report.clean
    assert report.left == [f"network {inner}"]


def test_dry_run_changes_nothing(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("dvwa"), free_port())
    seen = len(fake.calls)
    report = remove(ctx, Selection(), keep_fetched=False, dry_run=True)
    assert report.counts == {"container": 3, "network": 2, "volume": 1, "image": 3}
    assert not any(c[0] in ("rm", "start") or c[1:2] == ["rm"] for c in fake.calls[seen:])
    assert len(fake.containers) == 3


def test_things_from_before_are_never_removed_and_vanished_ones_are_named(
    ctx: Context, fake: Fake
) -> None:
    before = foreign(fake)
    started = start_lab(ctx, lab("vampi"), free_port())
    del fake.containers[before["mine"]]
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert report.clean
    assert report.gone == [f"container {before['mine'][:19]}"]


def test_a_baseline_that_holds_our_own_object_raises_an_alarm(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    baseline = ctx.state.baseline()
    assert baseline is not None

    ctx.state.save_baseline(
        Baseline(
            baseline.containers | set(fake.containers),
            baseline.networks,
            baseline.volumes,
            baseline.images,
        )
    )
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert not report.clean
    assert report.alarms


def test_the_baseline_is_made_once_when_nothing_of_ours_exists(ctx: Context, fake: Fake) -> None:
    foreign(fake)
    start_lab(ctx, lab("vampi"), free_port())
    first = ctx.state.baseline()
    start_lab(ctx, lab("vampi"), free_port())
    assert ctx.state.baseline() == first
    assert first is not None
    assert not any(
        ident in first.containers for ident in fake.containers if ident not in first.containers
    )


def test_the_state_is_gone_after_the_last_lab(ctx: Context) -> None:
    start_lab(ctx, lab("vampi"), free_port())
    assert ctx.state.baseline_file.exists()
    remove(ctx, Selection(), keep_fetched=False)
    assert not ctx.state.baseline_file.exists()
    assert not ctx.state.images_file.exists()


def test_a_gone_image_is_dropped_from_the_record(ctx: Context) -> None:
    ctx.state.save_pulled([Pulled("alpine@sha256:" + "b" * 64, "start", 1)])
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.clean
    assert ctx.state.pulled() == []


def test_a_failing_engine_during_cleanup_says_what_to_do(ctx: Context, fake: Fake) -> None:

    fake.kill_at = None
    original = fake.do_container_ls

    def broken(_args: list[str]) -> object:
        raise EngineError("docker went away")

    fake.do_container_ls = broken  # type: ignore[method-assign, assignment]
    with pytest.raises(EngineError):
        remove_instance(ctx, "deadbeef", keep_fetched=True)
    fake.do_container_ls = original  # type: ignore[method-assign]


def test_an_image_that_cannot_be_removed_is_reported_as_left(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    fake.do_image_rm = lambda _args: Result(1, "", "Error: nope")  # type: ignore[method-assign, assignment]
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert not report.clean
    assert {row.split()[0] for row in report.left} == {"image"}
    assert report.counts["image"] == 0


def test_owned_objects_are_judged_by_their_labels_not_by_what_the_filter_returned(
    ctx: Context, fake: Fake
) -> None:
    foreign(fake)
    first = start_lab(ctx, lab("vampi"), free_port())
    start_lab(ctx, lab("vampi"), free_port())
    everything = list(fake.containers)
    ctx.engine.ids = lambda kind, *_f: everything if kind == "container" else []  # type: ignore[method-assign]
    found = ctx.engine.owned("container", first.instance)
    assert {labels_of(item)[marks.ID] for item in found} == {first.instance}
    assert len(ctx.engine.owned("container")) == len(everything) - 4


def test_a_pull_that_may_still_finish_is_not_called_clean(ctx: Context) -> None:
    ref = "alpine@sha256:" + "c" * 64
    ctx.now = lambda: 1000.0
    ctx.state.save_pulled([Pulled(ref, "start", 0, 990.0)])
    report = remove(ctx, Selection(), keep_fetched=False)
    assert not report.clean
    assert "a pull was interrupted and may still finish" in report.left[0]
    assert ctx.state.pulled() == [Pulled(ref, "start", 0, 990.0)]
    ctx.now = lambda: 990.0 + remove_module.PULL_GRACE + 1
    later = remove(ctx, Selection(), keep_fetched=False)
    assert later.clean
    assert ctx.state.pulled() == []


def test_a_pull_that_finished_after_the_kill_is_removed_by_the_next_remove(
    ctx: Context, fake: Fake
) -> None:
    ref = "alpine@sha256:" + "d" * 64
    ctx.state.save_pulled([Pulled(ref, "start", 0, ctx.now())])
    assert not remove(ctx, Selection(), keep_fetched=False).clean
    fake.add_image(ref)
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.clean
    assert report.counts["image"] == 1
    assert not fake.images


def test_a_dry_run_promises_no_more_than_the_run_does(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    helper_id = str(fake.images[catalog.HELPER]["Id"])
    ident = fake.make_id()
    fake.containers[ident] = {
        "Id": ident, "Name": "/theirs", "Image": helper_id, "Config": {"Labels": {}},
        "HostConfig": {}, "State": {"Running": True}, "NetworkSettings": {"Networks": {}},
        "Mounts": [],
    }  # fmt: skip
    selection = Selection(instance=started.instance)
    planned = remove(ctx, selection, keep_fetched=True, dry_run=True)
    done = remove(ctx, selection, keep_fetched=True)
    assert planned.counts == done.counts
    assert planned.kept == done.kept
    assert planned.counts["image"] == 1
