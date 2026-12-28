import pytest

from labwipe import marks
from labwipe.proof import Proof, check_container, parse_answer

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
