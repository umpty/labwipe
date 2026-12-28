import asyncio
import socket
import threading
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from labwipe import catalog, cli, commands, compose, forward_script, hosts, marks, probe_script
from labwipe.context import Context
from labwipe.deploy import start_lab
from labwipe.engine import Engine, Refused, require_usable
from labwipe.images import ensure_image
from labwipe.remove import Selection, remove
from labwipe.state import Pulled, State
from tests.fake_docker import Fake
from tests.test_lab import free_port, lab, recording


def free() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# 1. the proxy closes what does not come from the gateway of its front network


def test_the_proxy_closes_a_connection_from_anywhere_else() -> None:
    async def scenario() -> tuple[bytes, bytes, list[str]]:
        reached: list[str] = []

        async def echo(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            reached.append("upstream")
            writer.write(b"hi")
            await writer.drain()
            writer.close()

        target = await asyncio.start_server(echo, "127.0.0.1", 0)
        tport = target.sockets[0].getsockname()[1]
        gate = asyncio.Semaphore(4)
        stranger_only = forward_script.parse_allowed("10.1.2.3")
        us_too = forward_script.parse_allowed("10.0.0.0/8,127.0.0.0/8")
        address = ("127.0.0.1", tport)
        shut = await asyncio.start_server(
            partial(forward_script.handle, gate, address, stranger_only), "127.0.0.1", 0
        )
        open_ = await asyncio.start_server(
            partial(forward_script.handle, gate, address, us_too), "127.0.0.1", 0
        )

        async def ask(server: asyncio.Server) -> bytes:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.sockets[0].getsockname()[1]
            )
            data = await asyncio.wait_for(reader.read(), 5)
            writer.close()
            await writer.wait_closed()
            return data

        result = (await ask(shut), await ask(open_), list(reached))
        for server in (target, shut, open_):
            server.close()
            await server.wait_closed()
        return result

    refused, allowed, reached = asyncio.run(scenario())
    assert refused == b""
    assert allowed == b"hi"
    assert reached == ["upstream"]


def test_the_allowed_peers_are_parsed_strictly() -> None:
    nets = forward_script.parse_allowed("172.19.0.1,10.0.0.0/24")
    assert [str(n) for n in nets] == ["172.19.0.1/32", "10.0.0.0/24"]
    with pytest.raises(ValueError, match="does not appear"):
        forward_script.parse_allowed("not-an-address")
    assert forward_script.parse_allowed("") == []
    assert not forward_script.permitted("1.2.3.4", [])
    assert not forward_script.permitted("garbage", forward_script.parse_allowed("1.2.3.4"))


def test_the_proxy_is_told_whom_to_serve_and_the_front_network_is_explicitly_nat(
    ctx: Context, fake: Fake
) -> None:
    start_lab(ctx, lab("vampi"), free_port())
    front = next(
        c for c in fake.calls if c[:2] == ["network", "create"] and c[-1].endswith("-front")
    )
    assert "com.docker.network.bridge.gateway_mode_ipv4=nat" in front
    inner = next(n for n in fake.networks.values() if str(n["Name"]).endswith("-lab"))
    proxy = next(c for c in fake.containers.values() if str(c["Name"]).endswith("-proxy"))
    allow = next(e for e in proxy["Config"]["Env"] if e.startswith("LABWIPE_ALLOW="))
    gateway = "172.30.0.1"
    assert allow.split("=", 1)[1].split(",") == [gateway, inner["IPAM"]["Config"][0]["Subnet"]]


def test_an_engine_that_says_the_firewall_rule_is_switched_off_is_refused(fake: Fake) -> None:
    fake.warnings = ["DOCKER_INSECURE_NO_IPTABLES_RAW is set"]
    with pytest.raises(Refused, match="DOCKER_INSECURE_NO_IPTABLES_RAW"):
        require_usable(Engine(fake))


# 2 and 3. only what carries our labels, our exact names and no tag of the user


def stranger(fake: Fake, kind: str, name: str, role: str) -> None:
    given = marks.labels("deadbeef", "dvwa", role)
    if kind == "container":
        ident = fake.make_id()
        fake.containers[ident] = {
            "Id": ident, "Name": "/" + name, "Image": "sha256:x", "Config": {"Labels": given},
            "HostConfig": {}, "State": {"Running": True}, "NetworkSettings": {"Networks": {}},
            "Mounts": [{"Type": "volume", "Name": "anon", "Anonymous": True}],
        }  # fmt: skip
    elif kind == "volume":
        fake.volumes[name] = {"Name": name, "Labels": given}
    else:
        ident = fake.make_id()
        fake.networks[ident] = {"Id": ident, "Name": name, "Labels": given, "Internal": False}


def test_an_object_that_only_carries_our_labels_is_not_ours(ctx: Context, fake: Fake) -> None:
    stranger(fake, "container", "MY-WORK", "lab")
    stranger(fake, "container", "labwipe-deadbeef-", "lab")
    stranger(fake, "container", "labwipe-cafe0000-app", "lab")
    stranger(fake, "volume", "my-notes", "volume")
    stranger(fake, "network", "my-net", "lab-network")
    stranger(fake, "network", "labwipe-deadbeef-proxy", "lab-network")
    for kind in ("container", "network", "volume"):
        assert ctx.engine.owned(kind) == []
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.counts == {"container": 0, "network": 0, "volume": 0, "image": 0}
    assert len(fake.containers) == 3
    assert len(fake.volumes) == 1
    assert len(fake.networks) == 2


def test_the_names_of_everything_we_make_are_the_names_we_accept(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("dvwa"), free_port())
    for kind in ("container", "network", "volume"):
        found = ctx.engine.owned(kind, started.instance)
        assert found
    probes = [c for c in fake.calls if c[0] == "run"]
    names = [c[c.index("--name") + 1] for c in probes]
    assert len(names) == 2
    assert all(marks.name_matches("probe", n, started.instance) for n in names)
    assert len(set(names)) == 2


def tagged(fake: Fake, ref: str, tags: list[str]) -> None:
    fake.images[ref]["RepoTags"] = tags


def test_an_image_with_a_tag_of_the_user_stays_and_is_said(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    ref = lab("vampi").services[0].image
    tagged(fake, ref, ["erev0s/vampi:latest"])
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert ref in fake.images
    assert report.clean
    assert any("vampi has a tag of yours" in row for row in report.kept)
    assert catalog.HELPER not in fake.images


def test_the_helper_with_a_tag_of_the_user_stays_too(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    tagged(fake, catalog.HELPER, ["python:3.13-alpine"])
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert catalog.HELPER in fake.images
    assert any("python has a tag of yours" in row for row in report.kept)


def test_a_committed_image_and_the_container_of_the_user_survive(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    committed = "my/notes:latest"
    fake.add_image(committed)
    fake.images[committed]["Config"] = {"Labels": marks.labels(started.instance, "vampi", "lab")}
    stranger(fake, "container", "MY-WORK", "lab")
    next(c for c in fake.containers.values() if c["Name"] == "/MY-WORK")["Image"] = fake.images[
        committed
    ]["Id"]
    remove(ctx, Selection(), keep_fetched=False)
    assert committed in fake.images
    assert [c["Name"] for c in fake.containers.values()] == ["/MY-WORK"]


# 4. a pull that can still come is never forgotten


def pending(ctx: Context, running: list[str]) -> str:
    ref = "alpine@sha256:" + "e" * 64
    ctx.state.save_pulled([Pulled(ref, "fetch", 0, 1.0)])
    ctx.processes = lambda: running
    return ref


def test_a_pull_that_is_still_running_is_never_forgotten(ctx: Context) -> None:
    ref = pending(
        ctx, [f"docker pull --quiet --platform linux/arm64 {'alpine@sha256:' + 'e' * 64}"]
    )
    ctx.now = lambda: 10.0**9
    report = remove(ctx, Selection(), keep_fetched=False)
    assert not report.clean
    assert "is still running" in report.left[0]
    assert [p.ref for p in ctx.state.pulled()] == [ref]


def test_a_pull_that_is_gone_is_dropped_and_the_engine_may_be_called_clean(ctx: Context) -> None:
    pending(ctx, ["docker ps", "vim docker-pull-notes.txt"])
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.clean
    assert ctx.state.pulled() == []


def test_when_the_processes_cannot_be_read_a_pull_may_still_come(ctx: Context) -> None:
    ref = "alpine@sha256:" + "f" * 64
    ctx.state.save_pulled([Pulled(ref, "fetch", 0, 1.0)])

    def broken() -> list[str]:
        raise OSError("no ps")

    ctx.processes = broken
    report = remove(ctx, Selection(), keep_fetched=False)
    assert not report.clean
    assert "could not be read" in report.left[0]
    assert len(ctx.state.pulled()) == 1


# 5. the raw compose file is read before docker sees it


RAW = [
    "include:\n  - ../outside.yml\nservices: {}\n",
    "services:\n  a:\n    image: x\n    extends:\n      file: ../outside.yml\n      service: b\n",
    "include: https://example.com/x.git\n",
    '{"include": ["x.yml"], "services": {}}',
    "services:\n  a:\n    extends: {service: b}\n",
]


@pytest.mark.parametrize("text", RAW)
def test_include_and_extends_are_refused_before_docker_reads_the_file(
    ctx: Context, fake: Fake, tmp_path: Path, text: str
) -> None:
    (tmp_path / "docker-compose.yml").write_text(text)
    with pytest.raises(Refused, match=r"include|extends"):
        compose.load(ctx, tmp_path, pin_tags=False)
    assert not any(c[0] == "compose" for c in fake.calls)


def test_a_comment_or_a_value_that_mentions_include_is_fine(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_text("# include: nothing\nservices: {}\n")
    fake.compose = {"services": {"a": {"image": "x@sha256:" + "a" * 64, "ports": [{"target": 80}]}}}
    assert compose.load(ctx, tmp_path, pin_tags=False).name


def test_a_compose_file_that_is_a_link_or_leaves_the_folder_is_refused(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "real.yml").write_text("services: {}\n")
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "compose.yml").symlink_to(outside / "real.yml")
    with pytest.raises(Refused, match="link"):
        compose.load(ctx, folder, pin_tags=False)
    assert not any(c[0] == "compose" for c in fake.calls)


# 6. the digest on both buildx versions


def test_the_digest_is_read_from_json_and_from_the_full_text(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    digest = "sha256:" + "a" * 64
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    body = {"services": {"w": {"image": "vulhub/flask:1.1.1", "ports": [{"target": 80}]}}}
    for style in ("json", "text"):
        fake.compose = body
        fake.digests["vulhub/flask:1.1.1"] = digest
        fake.buildx_style = style
        assert (
            compose.load(ctx, tmp_path, pin_tags=True).services[0].image == f"vulhub/flask@{digest}"
        )
    fake.buildx_style = "text"
    fake.digests["vulhub/flask:1.1.1"] = "garbage"
    with pytest.raises(Exception, match="digest"):
        compose.load(ctx, tmp_path, pin_tags=True)


# can wait


@pytest.mark.parametrize(
    ("key", "value"), [("command", "echo $HOME"), ("user", "${UID}"), ("entrypoint", ["/x", "$A"])]
)
def test_variables_are_refused_everywhere(
    ctx: Context, fake: Fake, tmp_path: Path, key: str, value: object
) -> None:
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    fake.compose = {
        "services": {"a": {"image": "x@sha256:" + "a" * 64, "ports": [{"target": 80}], key: value}}
    }
    with pytest.raises(Refused, match="variable"):
        compose.load(ctx, tmp_path, pin_tags=False)
    fake.compose = {
        "services": {
            "a": {
                "image": "x@sha256:" + "a" * 64,
                "ports": [{"target": 80}],
                "environment": {"A": "$HOME"},
            }
        }
    }
    with pytest.raises(Refused, match="variable"):
        compose.load(ctx, tmp_path, pin_tags=False)


def test_five_services_fit(ctx: Context, fake: Fake, tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    fake.compose = {
        "services": {
            f"s{n}": {"image": "x@sha256:" + "a" * 64, "ports": [{"target": 80}]} for n in range(5)
        }
    }
    assert len(compose.load(ctx, tmp_path, pin_tags=False).services) == 5


def test_a_refused_lock_does_not_free_the_lock_of_the_first(tmp_path: Path) -> None:
    first = State("e", tmp_path)
    with first.locked():
        with pytest.raises(Exception, match="another labwipe"), State("e", tmp_path).locked():
            pass
        with pytest.raises(Exception, match="another labwipe"), State("e", tmp_path).locked():
            pass
        assert (first.directory / "lock").exists()


def test_a_lab_that_is_stopped_is_not_removed_by_check(
    ctx: Context, fake: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    for item in fake.containers.values():
        item["State"] = {"Running": False}
    monkeypatch.setattr(commands, "make_context", lambda *, strict: ctx)  # noqa: ARG005
    assert cli.main(["check"]) == 1
    seen = capsys.readouterr()
    assert f"{started.instance}  vampi  stopped" in seen.out
    assert len(fake.containers) == 2


def test_remove_by_lab_says_that_fetched_images_stay(ctx: Context) -> None:
    for ref in (catalog.HELPER, lab("vampi").services[0].image):
        ensure_image(ctx, ref, "fetch")
    started = start_lab(ctx, lab("vampi"), free_port())
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert any("fetched images stay" in row for row in report.kept)


def test_a_port_that_is_busy_is_said(ctx: Context) -> None:
    said: list[str] = []
    ctx.say = said.append
    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    busy.listen(1)
    port = busy.getsockname()[1]
    try:
        started = start_lab(ctx, lab("vampi"), port)
    finally:
        busy.close()
    assert started.forwards[0].host_port != port
    assert any(f"port {port} is in use" in row for row in said)


def test_what_is_ignored_in_a_compose_file_is_said(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    said: list[str] = []
    ctx.say = said.append
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    fake.compose = {
        "services": {
            "a": {
                "image": "x@sha256:" + "a" * 64,
                "ports": [{"target": 80}],
                "deploy": {"x": 1},
                "mem_limit": "9g",
            }
        }
    }
    compose.load(ctx, tmp_path, pin_tags=False)
    assert "a: deploy is ignored, labwipe sets the limits" in said
    assert "a: mem_limit is ignored, labwipe sets the limits" in said


def test_a_volume_with_a_subpath_or_a_network_with_a_driver_is_refused(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    base = {"image": "x@sha256:" + "a" * 64, "ports": [{"target": 80}]}
    fake.compose = {
        "services": {
            "a": {
                **base,
                "volumes": [
                    {"type": "volume", "source": "d", "target": "/x", "volume": {"subpath": "a"}}
                ],
            }
        },
        "volumes": {"d": {}},
    }
    with pytest.raises(Refused, match="subpath"):
        compose.load(ctx, tmp_path, pin_tags=False)
    fake.compose = {"services": {"a": base}, "networks": {"default": {"driver": "host"}}}
    with pytest.raises(Refused, match="network default"):
        compose.load(ctx, tmp_path, pin_tags=False)


# the six breaks that nothing noticed


def test_the_outside_probe_is_told_to_try_the_proxy_the_lab_and_the_gateways(
    ctx: Context, fake: Fake
) -> None:
    seen: list[dict[str, Any]] = []
    fake.probe_answers = [recording(seen), recording(seen)]
    started = start_lab(ctx, lab("vampi"), free_port())
    groups = {g["label"]: g for g in seen[0]["groups"]}
    proxy_hosts = groups["proxy of the lab"]["hosts"]
    lab_hosts = groups["container of the lab"]["hosts"]
    assert proxy_hosts
    assert lab_hosts
    assert groups["proxy of the lab"]["ports"] == [started.forwards[0].listen_port]
    assert groups["container of the lab"]["ports"] == [started.forwards[0].port]
    assert groups["gateway of a Docker network"]["hosts"]
    inside = seen[1]
    assert inside["names"] == ["example.com", "github.com"]
    udp = {item["address"] for item in inside["udp"]}
    assert {"1.1.1.1", "127.0.0.3"} <= udp


def test_the_probe_script_asks_dns_over_udp_and_resolves_names() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def reply() -> None:
        data, peer = server.recvfrom(512)
        server.sendto(data + b"\0" * 16, peer)

    threading.Thread(target=reply, daemon=True).start()
    done = probe_script.run(
        {
            "control": {"kind": "tcp", "host": "127.0.0.1", "port": port},
            "groups": [],
            "udp": [{"label": "x", "address": "127.0.0.1", "port": port}],
            "names": ["localhost"],
        }
    )
    server.close()
    assert done["udp"] == [{"label": "x", "address": "127.0.0.1", "answered": True}]
    assert done["names"]["localhost"]  # type: ignore[index]


def test_the_routers_of_both_families_are_read() -> None:
    def run(args: list[str]) -> str | None:
        table = {
            "ip -j addr show": "[]",
            "ip -j -4 route show default": '[{"gateway": "192.168.1.1"}]',
            "ip -j -6 route show default": '[{"gateway": "2001:db8::1"}]',
            "ifconfig -a": "",
            "route -n get -inet default": "gateway: 192.168.1.1",
            "route -n get -inet6 default": "gateway: 2001:db8::1",
        }
        return table.get(" ".join(args))

    assert hosts.read_host(run, "linux").routers == ("192.168.1.1", "2001:db8::1")
    assert hosts.read_host(run, "darwin").routers == ("192.168.1.1", "2001:db8::1")


@pytest.mark.parametrize("tags", [["python@sha256:" + "a" * 64], ["x:<none>"], []])
def test_a_name_by_digest_is_not_a_tag_of_the_user(
    ctx: Context, fake: Fake, tags: list[str]
) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    tagged(fake, lab("vampi").services[0].image, tags)
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert report.counts["image"] == 2
