"""An in-memory stand in for the docker command, for the logic of labwipe.

It knows only the commands that labwipe sends and refuses any other. What it cannot show is
whether a real engine isolates a network: the tests in tests/engine do that.
"""

import contextlib
import json
import socket
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from labwipe.engine import Result

VALUE_FLAGS = {
    "--name", "--label", "--network", "--network-alias", "--dns", "--memory", "--memory-swap",
    "--cpus", "--pids-limit", "--log-opt", "--cap-drop", "--cap-add", "--security-opt",
    "--restart", "--pull", "--env", "--user", "--entrypoint", "--volume", "--publish",
    "--add-host", "--driver", "--opt", "--alias", "--platform", "--tail",
}  # fmt: skip

Item = dict[str, Any]


class Killed(BaseException):
    """The process was killed between two commands."""


def answer(**fields: object) -> str:
    return json.dumps(
        {
            "control": {"ok": True, "detail": "x"},
            "scan": {
                "tried": 10, "wanted": 10, "complete": True,
                "counts": {"open": 0, "refused": 0, "unreachable": 10, "timeout": 0, "other": 0},
                "open": [], "refused": [],
            },
            "unresolved": [], "udp": [], "names": {}, **fields,
        }
    )  # fmt: skip


def parse(args: Sequence[str]) -> tuple[dict[str, list[str]], list[str]]:
    flags: dict[str, list[str]] = {}
    rest: list[str] = []
    items = list(args)
    while items:
        item = items.pop(0)
        if item in VALUE_FLAGS:
            flags.setdefault(item, []).append(items.pop(0))
        elif item.startswith("-") and not rest:
            flags.setdefault(item, [])
        else:
            rest.append(item)
            if item.startswith("-"):
                continue
    return flags, rest


@dataclass
class Fake:
    arch: str = "arm64"
    version: str = "28.1.0"
    engine_id: str = "FAKE:ENGINE"
    containers: dict[str, Item] = field(default_factory=dict)
    networks: dict[str, Item] = field(default_factory=dict)
    volumes: dict[str, Item] = field(default_factory=dict)
    images: dict[str, Item] = field(default_factory=dict)
    calls: list[list[str]] = field(default_factory=list)
    kill_at: int | None = None
    dead: bool = False
    probes: list[str] = field(default_factory=list)
    probe_answers: list[Callable[[dict[str, Any]], str]] = field(default_factory=list)
    sockets: dict[str, socket.socket] = field(default_factory=dict)
    counter: int = 0
    pull_fails: bool = False
    stdin: str | None = None
    compose: dict[str, Any] = field(default_factory=dict)
    compose_raw: str = ""
    warnings: list[str] = field(default_factory=list)
    buildx_style: str = "json"
    platforms: dict[str, list[str]] = field(default_factory=dict)
    digests: dict[str, str] = field(default_factory=dict)

    def __call__(self, args: Sequence[str], *, stdin: str | None, timeout: float) -> Result:
        del timeout
        self.calls.append(list(args))
        if self.dead or (self.kill_at is not None and len(self.calls) > self.kill_at):
            self.dead = True
            raise Killed
        handler = getattr(self, "do_" + "_".join(args[:2]).replace("-", "_"), None)
        if handler is None:
            handler = getattr(self, "do_" + args[0], None)
        if handler is None:
            return Result(1, "", f"fake: no such command {list(args)}")
        self.stdin = stdin
        return handler(list(args))  # type: ignore[no-any-return]

    def address(self, second: int, last: int) -> str:
        return f"127.{second}.{self.counter % 250}.{last}"

    def make_id(self) -> str:
        self.counter += 1
        return f"{self.counter:064x}"

    def add_image(self, ref: str, arch: str | None = None) -> str:
        digest = ref.split("@")[1] if "@" in ref else ""
        ident = "sha256:" + self.make_id()
        self.images[ref] = {
            "Id": ident, "Architecture": arch or self.arch, "Size": 5_000_000,
            "RepoDigests": [ref] if digest else [], "Config": {"Volumes": None},
        }  # fmt: skip
        return ident

    def do_info(self, _args: list[str]) -> Result:
        info = {
            "OSType": "linux",
            "Architecture": "aarch64" if self.arch == "arm64" else "x86_64",
            "ID": self.engine_id,
            "Warnings": self.warnings,
        }
        return Result(0, json.dumps(info), "")

    def do_version(self, _args: list[str]) -> Result:
        return Result(0, self.version + "\n", "")

    def do_context_show(self, _args: list[str]) -> Result:
        return Result(0, "fake\n", "")

    def do_context_inspect(self, _args: list[str]) -> Result:
        return Result(0, "unix:///fake.sock\n", "")

    def table(self, kind: str) -> dict[str, Item]:
        return {"container": self.containers, "network": self.networks, "volume": self.volumes}[
            kind
        ]

    def listing(self, kind: str, args: list[str]) -> Result:
        wanted = [args[i + 1] for i, a in enumerate(args) if a == "--filter"]
        out = []
        for key, item in self.table(kind).items():
            config = item.get("Config")
            labels = (
                config.get("Labels", {}) if isinstance(config, dict) else item.get("Labels", {})
            )
            assert isinstance(labels, dict)
            if all(self.matches(labels, w) for w in wanted):
                out.append(key)
        return Result(0, "\n".join(out) + ("\n" if out else ""), "")

    @staticmethod
    def matches(labels: dict[str, str], wanted: str) -> bool:
        name, _, value = wanted.removeprefix("label=").partition("=")
        return name in labels and (not value or labels[name] == value)

    def do_container_ls(self, args: list[str]) -> Result:
        return self.listing("container", args)

    def do_network_ls(self, args: list[str]) -> Result:
        return self.listing("network", args)

    def do_volume_ls(self, args: list[str]) -> Result:
        return self.listing("volume", args)

    def do_image_ls(self, _args: list[str]) -> Result:
        ids = sorted({str(i["Id"]) for i in self.images.values()})
        return Result(0, "\n".join(ids) + "\n", "")

    def inspecting(self, kind: str, args: list[str]) -> Result:
        found = []
        for ident in args[2:]:
            for key, item in self.table(kind).items():
                if ident in (key, item.get("Name"), str(item.get("Name", "")).lstrip("/")):
                    found.append(item)
        if len(found) != len(args[2:]):
            return Result(1, "[]", "Error: No such object")
        return Result(0, json.dumps(found), "")

    def do_container_inspect(self, args: list[str]) -> Result:
        return self.inspecting("container", args)

    def do_network_inspect(self, args: list[str]) -> Result:
        return self.inspecting("network", args)

    def do_volume_inspect(self, args: list[str]) -> Result:
        return self.inspecting("volume", args)

    def do_container_rm(self, args: list[str]) -> Result:
        ident = args[-1]
        if ident not in self.containers:
            return Result(1, "", "Error: No such container")
        item = self.containers.pop(ident)
        self.close(ident)
        for name in [m["Name"] for m in item.get("Mounts", []) if m.get("Anonymous")]:
            self.volumes.pop(str(name), None)
        return Result(0, ident, "")

    def do_network_rm(self, args: list[str]) -> Result:
        ident = args[-1]
        item = next((k for k, n in self.networks.items() if ident in (k, n["Name"])), None)
        if item is None:
            return Result(1, "", "Error: No such network")
        name = self.networks[item]["Name"]
        if any(name in c["NetworkSettings"]["Networks"] for c in self.containers.values()):
            return Result(1, "", "Error: network has active endpoints")
        del self.networks[item]
        return Result(0, ident, "")

    def do_volume_rm(self, args: list[str]) -> Result:
        if self.volumes.pop(args[-1], None) is None:
            return Result(1, "", "Error: No such volume")
        return Result(0, args[-1], "")

    def do_image_inspect(self, args: list[str]) -> Result:
        item = self.images.get(args[-1])
        if item is None:
            item = next((i for i in self.images.values() if i["Id"] == args[-1]), None)
        if item is None:
            return Result(1, "[]", "Error: No such image")
        return Result(0, json.dumps([item]), "")

    def do_image_rm(self, args: list[str]) -> Result:
        item = self.images.get(args[-1])
        if item is None:
            return Result(1, "", "Error: No such image")
        if any(c["Image"] == item["Id"] for c in self.containers.values()):
            return Result(1, "", "Error: image is being used")
        del self.images[args[-1]]
        return Result(0, "", "")

    def do_pull(self, args: list[str]) -> Result:
        if self.pull_fails:
            return Result(1, "", "Error: pull access denied")
        self.add_image(args[-1])
        return Result(0, "", "")

    def do_network_create(self, args: list[str]) -> Result:
        flags, rest = parse(args[2:])
        labels = dict(item.split("=", 1) for item in flags.get("--label", []))
        ident = self.make_id()
        self.networks[ident] = {
            "Id": ident, "Name": rest[-1], "Driver": "bridge", "Internal": "--internal" in flags,
            "Options": dict(item.split("=", 1) for item in flags.get("--opt", [])),
            "Labels": labels,
            "IPAM": {
                "Config": [{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}]
                if "--internal" not in flags
                else [{"Subnet": "172.31.0.0/24"}]
            },
        }  # fmt: skip
        return Result(0, ident + "\n", "")

    def do_volume_create(self, args: list[str]) -> Result:
        flags, rest = parse(args[2:])
        self.volumes[rest[-1]] = {
            "Name": rest[-1],
            "Labels": dict(i.split("=", 1) for i in flags.get("--label", [])),
        }
        return Result(0, rest[-1] + "\n", "")

    def do_create(self, args: list[str]) -> Result:
        flags, rest = parse(args[1:])
        image = rest[0]
        if image not in self.images:
            return Result(1, "", f"Error: no such image {image}")
        ident = self.make_id()
        bindings: dict[str, list[dict[str, str]]] = {}
        for spec in flags.get("--publish", []):
            host, hport, cport = spec.split(":")
            bindings[cport] = [{"HostIp": host, "HostPort": hport}]
        network = flags["--network"][0]
        mounts = [{"Type": "volume", "Name": v.split(":")[0]} for v in flags.get("--volume", [])]
        self.containers[ident] = {
            "Id": ident, "Name": "/" + flags["--name"][0], "Image": self.images[image]["Id"],
            "Config": {
                "Labels": dict(i.split("=", 1) for i in flags.get("--label", [])),
                "Env": flags.get("--env", []),
            },
            "HostConfig": {"PortBindings": bindings, "Privileged": False,
                           "Binds": flags.get("--volume") or None,
                           "NetworkMode": network},
            "State": {"Running": False},
            "NetworkSettings": {"Networks": {network: {"IPAddress": self.address(9, 2)}}},
            "Mounts": mounts,
        }  # fmt: skip
        return Result(0, ident + "\n", "")

    def do_network_connect(self, args: list[str]) -> Result:
        _flags, rest = parse(args[2:])
        network, name = rest[-2], rest[-1]
        for item in self.containers.values():
            if item["Name"] == "/" + name:
                item["NetworkSettings"]["Networks"][network] = {"IPAddress": self.address(8, 3)}
                return Result(0, "", "")
        return Result(1, "", "Error: No such container")

    def do_start(self, args: list[str]) -> Result:
        for name in args[1:]:
            item = next((i for i in self.containers.values() if i["Name"] == "/" + name), None)
            if item is None:
                return Result(1, "", "Error: No such container")
            item["State"] = {"Running": True}
            for targets in item["HostConfig"]["PortBindings"].values():
                for target in targets:
                    self.listen(str(item["Id"]), int(target["HostPort"]))
        return Result(0, "", "")

    def do_compose(self, _args: list[str]) -> Result:
        return Result(0, self.compose_raw or json.dumps(self.compose), "")

    def do_buildx(self, args: list[str]) -> Result:
        if "--raw" in args:
            found = self.platforms.get(args[-1])
            if found is None:
                return Result(1, "", "Error: not found")
            manifests = [
                {"platform": {"os": "linux", "architecture": arch}, "digest": "sha256:" + "0" * 64}
                for arch in found
            ]
            return Result(0, json.dumps({"manifests": manifests}), "")
        digest = self.digests.get(args[3])
        if not digest:
            return Result(1, "", "Error: not found")
        if self.buildx_style == "text":
            return Result(0, f"Name:      {args[3]}\nMediaType: x\nDigest:    {digest}\n", "")
        return Result(0, json.dumps({"mediaType": "x", "digest": digest, "size": 1}) + "\n", "")

    def do_logs(self, _args: list[str]) -> Result:
        return Result(0, "log line\n", "")

    def do_run(self, args: list[str]) -> Result:
        self.probes.append(" ".join(args))
        config = json.loads(self.stdin or "{}")
        if self.probe_answers:
            return Result(0, self.probe_answers.pop(0)(config), "")
        return Result(0, answer(), "")

    def listen(self, ident: str, port: int) -> None:
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        sock.listen(8)
        self.sockets[ident] = sock

        def serve() -> None:
            while True:
                try:
                    client, _ = sock.accept()
                except OSError:
                    return
                client.recv(100)
                client.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
                client.close()

        threading.Thread(target=serve, daemon=True).start()

    def close(self, ident: str) -> None:
        sock = self.sockets.pop(ident, None)
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()

    def restart_process(self) -> None:
        """The next labwipe process: the engine is as the killed one left it."""
        self.dead = False
        self.kill_at = None

    def shutdown(self) -> None:
        for ident in list(self.sockets):
            self.close(ident)
