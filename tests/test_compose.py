import copy
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from labwipe import compose, deploy
from labwipe.context import Context
from labwipe.deploy import start_lab
from labwipe.engine import EngineError, Refused
from tests.fake_docker import Fake
from tests.test_lab import free_port

DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
GOOD: dict[str, Any] = {
    "name": "flask-ssti",
    "networks": {"default": {"name": "x_default"}},
    "volumes": {"data": {"name": "x_data"}},
    "services": {
        "web": {
            "image": f"vulhub/flask@{DIGEST}",
            "command": "python app.py --debug",
            "environment": {"A": "1"},
            "ports": [{"mode": "ingress", "protocol": "tcp", "published": "8000", "target": 8000}],
            "volumes": [{"type": "volume", "source": "data", "target": "/var/lib/x", "volume": {}}],
            "depends_on": {"db": {"condition": "service_started"}},
            "restart": "always",
            "networks": {"default": None},
        },
        "db": {"image": f"mariadb@{OTHER}", "environment": ["MYSQL_ROOT_PASSWORD=x"]},
    },
}


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    return tmp_path


def model(**changes: object) -> dict[str, Any]:
    made = copy.deepcopy(GOOD)
    made["services"]["web"].update(changes)
    return made


def load(
    ctx: Context, fake: Fake, folder: Path, body: dict[str, Any], *, pin_tags: bool = False
) -> Any:  # noqa: ANN401
    fake.compose = body
    return compose.load(ctx, folder, pin_tags=pin_tags)


def test_a_compose_file_becomes_a_lab(ctx: Context, fake: Fake, folder: Path) -> None:
    lab = load(ctx, fake, folder, GOOD)
    assert lab.name == "flask-ssti"
    web, db = lab.services
    assert web.command == ("python", "app.py", "--debug")
    assert web.env == (("A", "1"),)
    assert web.volumes == ("/var/lib/x",)
    assert db.env == (("MYSQL_ROOT_PASSWORD", "x"),)
    assert (web.memory_mb, web.cpus) == (512, 1.0)
    assert [(p.service, p.port, p.path) for p in lab.publish] == [("web", 8000, "")]


def test_the_entrypoint_is_split_into_program_and_arguments(
    ctx: Context, fake: Fake, folder: Path
) -> None:
    lab = load(ctx, fake, folder, model(entrypoint=["/run.sh", "--x"], command=["go"]))
    assert (lab.services[0].entrypoint, lab.services[0].command) == ("/run.sh", ("--x", "go"))


@pytest.mark.parametrize(
    "case",
    [
        ("privileged", True, "not isolated"),
        ("cap_add", ["SYS_ADMIN"], "capabilities are fixed"),
        ("devices", ["/dev/sda:/dev/sda"], "devices"),
        ("pid", "host", "process ids"),
        ("ipc", "host", "memory"),
        ("network_mode", "host", "network of labwipe"),
        ("security_opt", ["seccomp=unconfined"], "fixed"),
        ("build", {"context": "."}, "not pinned by digest"),
        ("env_file", [{"path": "/etc/passwd"}], "files are not read"),
        ("dns", ["8.8.8.8"], "names"),
        ("sysctls", {"net.x": 1}, "kernel"),
        ("volumes_from", ["other"], "shared"),
        ("tmpfs", ["/run"], "not supported"),
        ("pid_mode", "host", "not understood"),
        ("surprise", 1, "not understood"),
    ],
)
def test_what_would_weaken_the_isolation_is_refused_by_name(
    ctx: Context, fake: Fake, folder: Path, case: tuple[str, object, str]
) -> None:
    key, value, reason = case
    with pytest.raises(Refused, match=f"web: {key} .*{reason}"):
        load(ctx, fake, folder, model(**{key: value}))


@pytest.mark.parametrize(
    "mount",
    [
        {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"},
        {"type": "bind", "source": "/etc", "target": "/mnt"},
        {"type": "bind", "source": "data", "target": "/mnt"},
        {"type": "tmpfs", "target": "/run"},
        {"type": "volume", "source": "nothing", "target": "/x"},
        {"type": "volume", "source": "data", "target": "relative"},
    ],
)
def test_only_declared_named_volumes_are_mounted(
    ctx: Context, fake: Fake, folder: Path, mount: dict[str, str]
) -> None:
    with pytest.raises(Refused, match="web: "):
        load(ctx, fake, folder, model(volumes=[mount]))


def test_a_bind_mount_is_named_as_such_even_when_the_source_looks_like_a_volume(
    ctx: Context, fake: Fake, folder: Path
) -> None:
    mount = {"type": "bind", "source": "data", "target": "/mnt"}
    with pytest.raises(Refused, match="a bind mount is refused"):
        load(ctx, fake, folder, model(volumes=[mount]))


def test_a_volume_is_not_shared_between_services(ctx: Context, fake: Fake, folder: Path) -> None:
    body = model()
    body["services"]["db"]["volumes"] = [{"type": "volume", "source": "data", "target": "/y"}]
    with pytest.raises(Refused, match="shared"):
        load(ctx, fake, folder, body)


@pytest.mark.parametrize(
    "case",
    [
        ("volumes", {"data": {"external": True}}, "volume data is not supported"),
        ("volumes", {"data": {"driver": "nfs"}}, "volume data is not supported"),
        ("networks", {"other": {}}, "network other is not supported"),
        ("networks", {"default": {"external": True}}, "network default is not supported"),
        ("secrets", {"s": {}}, "top level key secrets"),
    ],
)
def test_the_top_level_is_checked_too(
    ctx: Context, fake: Fake, folder: Path, case: tuple[str, object, str]
) -> None:
    where, value, reason = case
    body = copy.deepcopy(GOOD)
    body[where] = value
    with pytest.raises(Refused, match=reason):
        load(ctx, fake, folder, body)


@pytest.mark.parametrize(
    "environment",
    [
        ["PASSTHROUGH"],
        {"KEY": None},
        {"A": "${HOME}"},
        {"A": "cost $$ 5"},
        {"bad name": "1"},
        {"A": "a\x00b"},
    ],
)
def test_an_environment_that_reads_this_computer_or_cannot_be_passed_is_refused(
    ctx: Context,
    fake: Fake,
    folder: Path,
    environment: Any,  # noqa: ANN401
) -> None:
    with pytest.raises(Refused):
        load(ctx, fake, folder, model(environment=environment))


def test_a_lab_without_a_tcp_port_is_refused(ctx: Context, fake: Fake, folder: Path) -> None:
    with pytest.raises(Refused, match="nothing to open"):
        load(ctx, fake, folder, model(ports=[{"protocol": "udp", "target": 53}]))


def test_a_tag_needs_a_decision(ctx: Context, fake: Fake, folder: Path) -> None:
    with pytest.raises(Refused, match=r"not pinned by digest.*--pin-tags"):
        load(ctx, fake, folder, model(image="vulhub/flask:1.1.1"))
    fake.digests["vulhub/flask:1.1.1"] = DIGEST
    lab = load(ctx, fake, folder, model(image="vulhub/flask:1.1.1"), pin_tags=True)
    assert lab.services[0].image == f"vulhub/flask@{DIGEST}"
    fake.digests["vulhub/flask:1.1.1"] = "garbage"
    with pytest.raises(EngineError, match=r"digest of vulhub/flask:1\.1\.1"):
        load(ctx, fake, folder, model(image="vulhub/flask:1.1.1"), pin_tags=True)


def test_a_tag_on_a_registry_with_a_port_keeps_its_port(
    ctx: Context, fake: Fake, folder: Path
) -> None:
    fake.digests["localhost:5000/lab:1"] = DIGEST
    lab = load(ctx, fake, folder, model(image="localhost:5000/lab:1"), pin_tags=True)
    assert lab.services[0].image == f"localhost:5000/lab@{DIGEST}"


def test_too_many_or_too_large_a_lab_is_refused(ctx: Context, fake: Fake, folder: Path) -> None:
    body = copy.deepcopy(GOOD)
    for number in range(4):
        body["services"][f"extra{number}"] = {"image": f"x@{DIGEST}"}
    with pytest.raises(Refused, match="1 to 5 services"):
        load(ctx, fake, folder, body)
    body["services"] = {
        f"s{n}": {"image": f"x@{DIGEST}", "ports": [{"target": 80}]} for n in range(5)
    }
    with pytest.raises(Refused, match="over the limit"):
        load(ctx, fake, folder, body)
    with pytest.raises(Refused, match="1 to 5 services"):
        load(ctx, fake, folder, {"services": {}})


def test_a_bad_service_name_or_no_image_is_refused(ctx: Context, fake: Fake, folder: Path) -> None:
    body = copy.deepcopy(GOOD)
    body["services"]["Bad_Name"] = body["services"].pop("web")
    with pytest.raises(Refused, match="service name"):
        load(ctx, fake, folder, body)
    with pytest.raises(Refused, match="no image"):
        load(ctx, fake, folder, model(image=""))


def test_names_are_made_safe(ctx: Context, fake: Fake, folder: Path) -> None:
    for given, wanted in (("My_Lab.v2", "my-lab-v2"), ("9lives", "x-9lives"), ("a" * 50, "a" * 30)):
        assert load(ctx, fake, folder, {**GOOD, "name": given}).name == wanted
    body = {**GOOD, "name": "---"}
    assert load(
        ctx, fake, folder, {**body, "name": ""}
    ).name == folder.resolve().name.lower().replace("_", "-").replace(".", "-")[:30].strip("-")
    with pytest.raises(Refused, match="no usable name"):
        load(ctx, fake, folder, body)


def test_the_folder_and_its_file_are_checked(ctx: Context, tmp_path: Path) -> None:
    with pytest.raises(Refused, match="is not a folder"):
        compose.load(ctx, tmp_path / "nothing", pin_tags=False)
    with pytest.raises(Refused, match=r"there is no docker-compose\.yml"):
        compose.load(ctx, tmp_path, pin_tags=False)
    (tmp_path / "compose.yaml").write_text("x" * (compose.MAX_FILE + 1))
    with pytest.raises(Refused, match="is larger than"):
        compose.load(ctx, tmp_path, pin_tags=False)


def test_an_answer_that_is_not_json_is_an_error(ctx: Context, fake: Fake, folder: Path) -> None:
    fake.compose_raw = "not json"
    with pytest.raises(EngineError, match="not JSON"):
        compose.load(ctx, folder, pin_tags=False)


def test_an_imported_lab_starts_and_is_removed_like_any_other(
    ctx: Context, fake: Fake, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(deploy, "TCP_WAIT", 0.05)
    lab = load(ctx, fake, folder, GOOD)
    started = start_lab(ctx, lab, free_port())
    assert started.lab == "flask-ssti"
    creates = [c for c in fake.calls if c[0] == "create"]
    assert len(creates) == 3
    assert all("--cap-drop" in c and "ALL" in c for c in creates)
    assert json.dumps(fake.calls)


def test_a_silent_or_talking_server_is_up_and_a_closed_connection_is_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(deploy, "TCP_WAIT", 0.1)
    for greeting in (b"", b"hello"):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def talk(listener: socket.socket = server, said: bytes = greeting) -> None:
            client, _ = listener.accept()
            client.sendall(said)
            time.sleep(0.3)
            client.close()

        thread = threading.Thread(target=talk)
        thread.start()
        assert deploy.answers_tcp(port) is True
        thread.join()
        server.close()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    assert deploy.answers_tcp(closed_port) is False


def test_a_proxy_that_hangs_up_means_the_lab_is_not_up() -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def hang_up() -> None:
        client, _ = server.accept()
        client.close()

    thread = threading.Thread(target=hang_up)
    thread.start()
    assert deploy.answers_tcp(server.getsockname()[1]) is False
    thread.join()
    server.close()
