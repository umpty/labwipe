import json
import socket
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from labwipe import catalog, deploy, marks
from labwipe.context import Context
from labwipe.deploy import NotProven, start_lab
from labwipe.engine import EngineError, Refused, labels_of
from labwipe.hosts import HostView
from labwipe.remove import Selection, remove
from tests.fake_docker import Fake, answer

ALL_ADDRESSES = "0.0.0.0"  # noqa: S104
LAST_TEST_PORT = 60000


def free_port() -> int:
    while True:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if 1024 < port < LAST_TEST_PORT:
            return port


def recording(seen: list[dict[str, Any]]) -> Callable[[dict[str, Any]], str]:
    def probe(config: dict[str, Any]) -> str:
        seen.append(config)
        return answer()

    return probe


def lab(name: str) -> catalog.Lab:
    found = catalog.find(name)
    assert found is not None
    return found


def leftovers(fake: Fake) -> dict[str, int]:
    return {
        "containers": len(fake.containers),
        "networks": len(fake.networks),
        "volumes": len(fake.volumes),
        "images": len(fake.images),
    }


def test_starts_a_lab_on_loopback_only(ctx: Context, fake: Fake) -> None:
    port = free_port()
    started = start_lab(ctx, lab("vampi"), port)
    assert started.forwards[0].host_port == port
    proxy = next(c for c in fake.containers.values() if c["Name"].endswith("-proxy"))
    assert proxy["HostConfig"]["PortBindings"] == {
        "9000/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
    }
    published = [c for c in fake.calls if "--publish" in c]
    assert len(published) == 1
    assert published[0][published[0].index("--publish") + 1] == f"127.0.0.1:{port}:9000/tcp"
    assert "-p" not in {item for call in fake.calls for item in call}
    assert "--publish-all" not in {item for call in fake.calls for item in call}


def test_every_object_carries_the_labels_and_the_same_id(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("dvwa"), free_port())
    for table in (fake.containers, fake.networks, fake.volumes):
        assert table
        for item in table.values():
            found = labels_of(item)
            assert found[marks.MARK] == "1"
            assert found[marks.ID] == started.instance
            assert found[marks.LAB] == "dvwa"


def test_the_lab_network_is_internal_and_isolated(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("vampi"), free_port())
    inner = next(n for n in fake.networks.values() if str(n["Name"]).endswith("-lab"))
    assert inner["Internal"] is True
    assert inner["Options"] == {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}


def test_lab_containers_are_limited_and_hardened(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("dvwa"), free_port())
    creates = [c for c in fake.calls if c[0] == "create"]
    assert len(creates) == 3
    for call in creates:
        joined = " ".join(call)
        assert "--cap-drop ALL" in joined
        assert "--security-opt no-new-privileges" in joined
        assert {"--memory", "--cpus", "--pids-limit"} <= set(call)
        assert "--privileged" not in call
        assert "--volume /" not in joined
        assert "docker.sock" not in joined


def test_total_limits_stay_inside_two_gigabytes_and_three_processors() -> None:
    for each in catalog.LABS:
        catalog.validate(each)


def test_the_volume_of_an_image_is_ours_not_anonymous(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("dvwa"), free_port())
    mounts = [m for c in fake.containers.values() for m in c["Mounts"]]
    assert [m["Name"] for m in mounts] == [next(iter(fake.volumes))]


def test_an_image_pulled_by_start_is_removed_with_the_lab(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    assert len(fake.images) == 2
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert report.clean
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}
    assert not ctx.state.directory.exists()


def test_an_image_that_was_there_before_stays(ctx: Context, fake: Fake) -> None:
    for service in lab("vampi").services:
        fake.add_image(service.image)
    started = start_lab(ctx, lab("vampi"), free_port())
    remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert list(fake.images) == [lab("vampi").services[0].image]


def test_a_lab_is_refused_when_the_image_does_not_fit_this_machine(
    ctx: Context, fake: Fake
) -> None:

    with pytest.raises(Refused, match="only built for amd64"):
        start_lab(ctx, lab("dvga"), free_port())
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def test_an_unpinned_image_is_refused() -> None:

    base = lab("vampi")
    bad = replace(base, services=(replace(base.services[0], image="erev0s/vampi:latest"),))
    with pytest.raises(Refused, match="not pinned by digest"):
        catalog.validate(bad)


def test_a_failed_pull_leaves_nothing_and_no_record(ctx: Context, fake: Fake) -> None:

    fake.pull_fails = True
    with pytest.raises(EngineError, match="pull"):
        start_lab(ctx, lab("vampi"), free_port())
    assert ctx.state.pulled() == []
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def leak(**fields: object) -> list[object]:
    return [lambda _config: answer(**fields)]


def test_a_port_that_another_container_can_open_stops_the_lab(ctx: Context, fake: Fake) -> None:
    fake.probe_answers = leak(
        scan={
            "tried": 4,
            "wanted": 4,
            "complete": True,
            "counts": {"open": 1, "refused": 0, "unreachable": 3, "timeout": 0, "other": 0},
            "open": [["address of this computer", "192.168.1.5", 18000]],
            "refused": [],
        }
    )  # type: ignore[assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert caught.value.proof.findings == [
        "another container reaches port 18000 on 192.168.1.5 (address of this computer)"
    ]
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def inside(**fields: object) -> list[object]:
    return [lambda _c: answer(), lambda _c: answer(**fields)]


def test_a_lab_that_reaches_the_host_is_stopped(ctx: Context, fake: Fake) -> None:
    refused = [["this computer or its router", "172.17.0.1", 22]]
    fake.probe_answers = inside(
        scan={
            "tried": 4,
            "wanted": 4,
            "complete": True,
            "counts": {"open": 0, "refused": 1, "unreachable": 3, "timeout": 0, "other": 0},
            "open": [],
            "refused": refused,
        }
    )  # type: ignore[assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert "the lab reaches port 22 on 172.17.0.1" in caught.value.proof.findings[0]
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


@pytest.mark.parametrize(
    ("fields", "text"),
    [
        (
            {"udp": [{"label": "a name server", "address": "1.1.1.1", "answered": True}]},
            "1.1.1.1 answers",
        ),
        ({"names": {"example.com": ["93.184.216.34"]}}, "resolves example.com"),
    ],
)
def test_a_lab_that_resolves_names_or_asks_dns_is_stopped(
    ctx: Context, fake: Fake, fields: dict[str, object], text: str
) -> None:
    fake.probe_answers = inside(**fields)  # type: ignore[assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert any(text in item for item in caught.value.proof.findings)
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


@pytest.mark.parametrize(
    ("fields", "text"),
    [
        ({"control": {"ok": False, "detail": "no route"}}, "cannot connect at all"),
        (
            {
                "scan": {
                    "tried": 1,
                    "wanted": 9,
                    "complete": False,
                    "counts": {"refused": 0},
                    "open": [],
                    "refused": [],
                }
            },
            "ran out of time",
        ),
    ],
)
def test_a_probe_that_proves_nothing_does_not_pass(
    ctx: Context, fake: Fake, fields: dict[str, object], text: str
) -> None:
    fake.probe_answers = leak(**fields)  # type: ignore[assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert any(text in item for item in caught.value.proof.unproven)
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def test_a_probe_that_gives_garbage_does_not_pass(ctx: Context, fake: Fake) -> None:
    fake.probe_answers = [lambda _c: "not json"]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert "gave no usable answer" in caught.value.proof.unproven[0]


def test_an_unreadable_host_does_not_pass(ctx: Context, fake: Fake) -> None:

    ctx.read_host = lambda: HostView((), (), ("the addresses of this computer (ip addr)",))
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert "could not read" in caught.value.proof.unproven[0]
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def test_a_network_that_is_not_isolated_stops_the_lab(ctx: Context, fake: Fake) -> None:
    original = fake.do_network_create

    def create(args: list[str]) -> object:
        return original([a for a in args if a != "--internal"])

    fake.do_network_create = create  # type: ignore[method-assign, assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert "not internal and isolated" in caught.value.proof.findings[0]


def test_a_port_published_on_every_address_stops_the_lab(ctx: Context, fake: Fake) -> None:
    original = fake.do_start

    def start(args: list[str]) -> object:
        for item in fake.containers.values():
            for targets in item["HostConfig"]["PortBindings"].values():
                for target in targets:
                    target["HostIp"] = ALL_ADDRESSES
        return original(args)

    fake.do_start = start  # type: ignore[method-assign, assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert "publishes 9000/tcp on 0.0.0.0" in " ".join(caught.value.proof.findings)


def test_the_outside_probe_runs_on_another_network_and_inside_on_the_lab(
    ctx: Context, fake: Fake
) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    networks = [p.split("--network ")[1].split()[0] for p in fake.probes]
    assert networks == [f"labwipe-{started.instance}-probe", f"labwipe-{started.instance}-lab"]
    assert all("--cap-drop ALL" in p and "--rm" in p for p in fake.probes)


def test_the_probe_sends_what_it_must_try(ctx: Context, fake: Fake) -> None:
    seen: list[dict[str, Any]] = []
    fake.probe_answers = [recording(seen), recording(seen)]
    start_lab(ctx, lab("vampi"), free_port())
    outside, inside_config = seen
    groups = {g["label"]: g for g in outside["groups"]}
    assert "127.0.0.2" in groups["address of this computer"]["hosts"]
    assert groups["address of this computer"]["ports"][0] >= 1024
    inner = {g["label"]: g for g in inside_config["groups"]}
    assert "127.0.0.3" in inner["this computer or its router"]["hosts"]
    assert {"1.1.1.1", "2606:4700:4700::1111"} <= set(inner["the internet"]["hosts"])
    assert inside_config["control"]["kind"] == "tcp"
    assert json.dumps(inside_config)


def test_a_full_check_tries_every_port(ctx: Context, fake: Fake) -> None:
    seen: list[dict[str, Any]] = []
    fake.probe_answers = [lambda _c: answer(), recording(seen)]
    start_lab(ctx, lab("vampi"), free_port(), full=True)
    ports = seen[0]["groups"][0]["ports"]
    assert len(ports) == 65535


def test_an_interrupted_start_removes_what_it_made(ctx: Context, fake: Fake) -> None:
    original = fake.do_start

    def start(args: list[str]) -> object:
        original(args)
        raise KeyboardInterrupt

    fake.do_start = start  # type: ignore[method-assign, assignment]
    with pytest.raises(KeyboardInterrupt):
        start_lab(ctx, lab("dvwa"), free_port())
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def test_a_lab_that_stops_is_reported_with_its_log(ctx: Context, fake: Fake) -> None:

    original = fake.do_start

    def start(args: list[str]) -> object:
        result = original(args)
        for item in fake.containers.values():
            item["State"] = {"Running": False}
        fake.close(next(iter(fake.sockets)))
        return result

    fake.do_start = start  # type: ignore[method-assign, assignment]
    with pytest.raises(EngineError, match="stopped: log line"):
        start_lab(ctx, lab("vampi"), free_port())
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}


def test_every_container_and_probe_gets_the_dns_that_does_not_answer(
    ctx: Context, fake: Fake
) -> None:
    start_lab(ctx, lab("dvwa"), free_port())
    made = [c for c in fake.calls if c[0] == "create"] + [c for c in fake.calls if c[0] == "run"]
    assert len(made) == 5
    for call in made:
        assert call[call.index("--dns") + 1] == "192.0.2.1"


def test_a_volume_that_an_image_declares_gets_a_volume_of_ours(ctx: Context, fake: Fake) -> None:
    service = lab("vampi").services[0]
    fake.add_image(service.image)
    fake.images[service.image]["Config"] = {"Volumes": {"/data": {}, "/cache": {}}}
    start_lab(ctx, lab("vampi"), free_port())
    mounts = [m for c in fake.containers.values() for m in c["Mounts"]]
    assert len(mounts) == 2
    assert {m["Name"] for m in mounts} == set(fake.volumes)
    create = next(c for c in fake.calls if c[0] == "create" and service.image in c)
    assert create.count("--volume") == 2


def test_a_lab_over_the_limits_is_refused_before_anything_is_pulled(
    ctx: Context, fake: Fake
) -> None:
    base = lab("vampi")
    big = replace(base, services=(replace(base.services[0], memory_mb=4096),))
    with pytest.raises(Refused, match="over the limit"):
        start_lab(ctx, big, free_port())
    assert not any(c[0] in ("pull", "create") for c in fake.calls)


def test_a_computer_without_a_network_address_is_said_to_have_none_to_try(ctx: Context) -> None:
    ctx.read_host = lambda: HostView((), (), ())
    started = start_lab(ctx, lab("vampi"), free_port())
    assert started.proof.notes == [
        "this computer has no address on a network, so none was tried",
        "no router was found, so none was tried",
    ]


def test_a_lab_that_never_answers_is_removed_with_the_end_of_its_log(
    ctx: Context, fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(deploy, "answers", lambda _forward: False)
    ticks = iter(range(0, 10_000, 100))
    ctx.clock = lambda: float(next(ticks))
    with pytest.raises(EngineError, match=r"did not answer within 240 s: log line"):
        start_lab(ctx, lab("vampi"), free_port())
    assert leftovers(fake) == {"containers": 0, "networks": 0, "volumes": 0, "images": 0}
