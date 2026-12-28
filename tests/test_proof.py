import pytest

from labwipe import deploy, marks, proof
from labwipe.context import Context
from labwipe.deploy import NotProven, start_lab
from labwipe.engine import Refused
from labwipe.images import check_present, ensure_image
from labwipe.proof import Proof, check_container, parse_answer
from labwipe.state import Pulled
from tests.fake_docker import Fake, answer
from tests.test_lab import free_port, lab

WIDE = "0.0.0.0"  # noqa: S104


def container(role: str, **host: object) -> dict[str, object]:
    return {
        "Name": "/labwipe-x-app",
        "Config": {"Labels": {marks.MARK: "1", marks.ID: "deadbeef", marks.ROLE: role}},
        "HostConfig": {"PortBindings": {}, **host},
        "NetworkSettings": {"Networks": {"inner": {}}},
        "Mounts": [],
    }


def findings(item: dict[str, object]) -> list[str]:
    proof = Proof()
    check_container(item, "inner", "front", proof)
    return proof.findings


def test_a_named_volume_is_not_a_folder_of_this_computer() -> None:
    assert findings(container("lab", Binds=["labwipe-x-app-v0:/var/lib/mysql"])) == []


@pytest.mark.parametrize("source", ["/etc", "/var/run/docker.sock", "./here", "~/there"])
def test_a_folder_of_this_computer_is_a_finding(source: str) -> None:
    assert findings(container("lab", Binds=[f"{source}:/x"])) == [
        "labwipe-x-app has a folder of this computer mounted"
    ]


def test_a_bind_mount_is_a_finding_even_without_binds() -> None:
    item = container("lab")
    item["Mounts"] = [{"Type": "bind", "Source": "/etc"}]
    assert findings(item) == ["labwipe-x-app has a folder of this computer mounted"]


@pytest.mark.parametrize("mode", [{"Privileged": True}, {"PidMode": "host"}, {"IpcMode": "host"}])
def test_sharing_the_host_is_a_finding(mode: dict[str, object]) -> None:
    assert findings(container("lab", **mode)) == ["labwipe-x-app shares the host"]


def test_only_the_proxy_may_publish_and_only_on_loopback() -> None:
    ours = {"9000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18000"}]}
    wide = {"9000/tcp": [{"HostIp": WIDE, "HostPort": "18000"}]}
    item = container("proxy", PortBindings=ours)
    item["NetworkSettings"] = {"Networks": {"inner": {}, "front": {}}}
    assert findings(item) == []
    item = container("proxy", PortBindings=wide)
    item["NetworkSettings"] = {"Networks": {"inner": {}, "front": {}}}
    assert findings(item) == [f"labwipe-x-app publishes 9000/tcp on {WIDE}"]
    assert findings(container("lab", PortBindings=ours)) == [
        "labwipe-x-app publishes 9000/tcp on 127.0.0.1"
    ]


def test_a_container_on_another_network_is_a_finding() -> None:
    item = container("lab")
    item["NetworkSettings"] = {"Networks": {"inner": {}, "bridge": {}}}
    assert "is on the networks ['bridge', 'inner'], not ['inner']" in findings(item)[0]


def test_a_container_that_cannot_be_read_is_a_finding() -> None:
    item = container("lab")
    item["HostConfig"] = None
    assert len(findings(item)) == 1


@pytest.mark.parametrize(
    "raw",
    [
        None,
        [],
        {},
        {"scan": {}},
        {
            "scan": {"complete": True, "tried": "x", "counts": {"refused": 0}},
            "control": {"ok": True},
        },
    ],
)
def test_an_answer_that_is_not_what_the_probe_writes_is_refused(raw: object) -> None:
    assert parse_answer(raw) is None


def test_this_computer_reaching_the_port_on_another_address_stops_the_lab(
    ctx: Context, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = proof.tcp_state
    monkeypatch.setattr(
        proof, "tcp_state", lambda a, p, w=0.2: "open" if a == "127.0.0.2" else real(a, p, w)
    )
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert any(
        "this computer reaches port" in row and "127.0.0.2" in row
        for row in caught.value.proof.findings
    )


def test_a_lab_that_does_not_answer_on_loopback_is_not_proven(
    ctx: Context, fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(deploy, "wait_until_ready", lambda *_a: None)
    original = fake.do_start

    def start(args: list[str]) -> object:
        result = original(args)
        for ident in list(fake.sockets):
            fake.close(ident)
        return result

    fake.do_start = start  # type: ignore[method-assign, assignment]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert any("does not answer on 127.0.0.1" in row for row in caught.value.proof.unproven)


def scan(**counts: object) -> dict[str, object]:
    return {
        "tried": 5, "wanted": 5, "complete": True,
        "counts": {"open": 0, "refused": 0, "unreachable": 5, "timeout": 0, "other": 0, **counts},
        "open": [], "refused": [],
    }  # fmt: skip


def test_a_lab_that_connects_out_is_stopped_even_when_the_listing_is_cut_off(
    ctx: Context, fake: Fake
) -> None:
    opened = [["the internet", "1.1.1.1", 443]]
    fake.probe_answers = [
        lambda _c: answer(),
        lambda _c: answer(scan={**scan(open=1, refused=900), "open": opened}),
    ]
    with pytest.raises(NotProven) as caught:
        start_lab(ctx, lab("vampi"), free_port())
    assert "the lab reaches port 443 on 1.1.1.1 (the internet)" in caught.value.proof.findings
    assert "the lab got an answer from 900 ports in all" in caught.value.proof.findings


def test_an_image_with_another_digest_than_asked_is_refused(ctx: Context, fake: Fake) -> None:
    service = lab("vampi").services[0]
    fake.add_image(service.image)
    fake.images[service.image]["RepoDigests"] = ["erev0s/vampi@sha256:" + "9" * 64]
    with pytest.raises(Refused, match="does not have that digest"):
        start_lab(ctx, lab("vampi"), free_port())
    assert not fake.containers


def test_an_image_for_another_architecture_is_refused(ctx: Context, fake: Fake) -> None:
    fake.add_image(lab("vampi").services[0].image, arch="amd64")
    with pytest.raises(Refused, match="is for amd64, not for arm64"):
        start_lab(ctx, lab("vampi"), free_port())


def test_an_image_by_id_must_be_that_image(ctx: Context, fake: Fake) -> None:
    ident = fake.add_image("local:one")
    assert ensure_image(ctx, ident, "start") is False
    other: dict[str, object] = {"Id": "sha256:" + "1" * 64, "Architecture": "arm64"}
    with pytest.raises(Refused, match="not the image with that id"):
        check_present(ctx, ident, other)
    with pytest.raises(Refused, match="cannot be pulled by id"):
        ensure_image(ctx, "sha256:" + "2" * 64, "start")


def test_a_pull_that_was_interrupted_before_is_recorded_once(ctx: Context, fake: Fake) -> None:
    ref = lab("vampi").services[0].image
    ctx.state.save_pulled([Pulled(ref, "start", 0)])
    assert ensure_image(ctx, ref, "start") is True
    assert [item.ref for item in ctx.state.pulled()] == [ref]
    assert ctx.state.pulled()[0].size == 5_000_000
