import socket
from dataclasses import dataclass

from labwipe import marks
from labwipe.catalog import (
    HELPER,
    HELPER_CPUS,
    HELPER_MEMORY_MB,
    HELPER_PIDS,
    Lab,
    Service,
    validate,
)
from labwipe.context import Context
from labwipe.engine import EngineError, Refused, labels_of
from labwipe.images import declared_volumes, ensure_image, inspect_image
from labwipe.jsonview import sequence, text
from labwipe.proof import (
    GATEWAY_OPTION,
    LOOPBACK,
    NOBODY,
    Forward,
    Proof,
    Subject,
    hardening,
    prove,
    script,
)
from labwipe.state import Baseline

READY_WAIT = 240.0
HTTP_WAIT = 5.0
TCP_WAIT = 1.0
PORT_TRIES = 200
LISTEN_BASE = 9000
LOG_LINES = "6"
LOG_SIZE = "5m"
DNS = "192.0.2.1"
FRONT_MODE = "com.docker.network.bridge.gateway_mode_ipv4"


class NotProven(Exception):  # noqa: N818
    """The lab was started, could not be proven isolated, and was removed again."""

    def __init__(self, proof: Proof) -> None:
        super().__init__("isolation not proven")
        self.proof = proof


@dataclass(frozen=True)
class Started:
    instance: str
    lab: str
    forwards: tuple[Forward, ...]
    proof: Proof


def free_ports(first: int, count: int) -> list[int]:
    """Ports on the loopback address that nobody listens on, from first on."""
    found: list[int] = []
    candidate = first
    while len(found) < count and candidate < first + PORT_TRIES:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((LOOPBACK, candidate))
            except OSError:
                pass
            else:
                found.append(candidate)
        candidate += 1
    if len(found) < count:
        raise EngineError(f"no free port from {first} on")
    return found


def publish_args(host_port: int, listen_port: int) -> list[str]:
    """The only way a port is published: on the loopback address, and nowhere else."""
    return ["--publish", f"{LOOPBACK}:{host_port}:{listen_port}/tcp"]


def limits(memory_mb: int, cpus: float, pids: int) -> list[str]:
    return [
        "--memory", f"{memory_mb}m", "--memory-swap", f"{memory_mb}m",
        "--cpus", f"{cpus:g}", "--pids-limit", str(pids),
        "--log-opt", f"max-size={LOG_SIZE}", "--log-opt", "max-file=1",
    ]  # fmt: skip


def snapshot(ctx: Context) -> Baseline:
    """Everything on the engine now, except the images that labwipe pulled before."""
    engine = ctx.engine
    ours = {text(found, "Id") for p in ctx.state.pulled() if (found := inspect_image(ctx, p.ref))}
    return Baseline(
        frozenset(engine.ids("container")),
        frozenset(engine.ids("network")),
        frozenset(engine.ids("volume")),
        frozenset(engine.image_ids()) - ours,
    )


def idle(ctx: Context) -> bool:
    return not any(ctx.engine.owned(kind) for kind in ("container", "network", "volume"))


def make_networks(ctx: Context, instance: str, lab: str) -> tuple[str, str]:
    inner, front = f"labwipe-{instance}-lab", f"labwipe-{instance}-front"
    inner_labels = marks.label_args(marks.labels(instance, lab, "lab-network"))
    front_labels = marks.label_args(marks.labels(instance, lab, "front-network"))
    ctx.engine.call(
        "network", "create", "--driver", "bridge", "--internal",
        "--opt", f"{GATEWAY_OPTION}=isolated", *inner_labels, inner,
    )  # fmt: skip
    ctx.engine.call(
        "network",
        "create",
        "--driver",
        "bridge",
        "--opt",
        f"{FRONT_MODE}=nat",
        *front_labels,
        front,
    )
    return inner, front


def make_volume(ctx: Context, instance: str, lab: str, owner: str, number: int) -> str:
    name = f"labwipe-{instance}-{owner}-v{number}"
    ctx.engine.call(
        "volume", "create", *marks.label_args(marks.labels(instance, lab, "volume")), name
    )
    return name


def service_args(ctx: Context, instance: str, lab: Lab, service: Service, inner: str) -> list[str]:
    declared = declared_volumes(ctx, service.image)
    paths = [*service.volumes, *(path for path in declared if path not in service.volumes)]
    args = [
        "create", "--name", f"labwipe-{instance}-{service.name}",
        *marks.label_args(marks.labels(instance, lab.name, "lab")),
        "--network", inner, "--network-alias", service.name, "--dns", DNS,
        *limits(service.memory_mb, service.cpus, service.pids),
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--restart", "no", "--pull", "never",
    ]  # fmt: skip
    for cap in service.caps:
        args += ["--cap-add", cap]
    for key, value in service.env:
        args += ["--env", f"{key}={value}"]
    if service.user:
        args += ["--user", service.user]
    if service.entrypoint:
        args += ["--entrypoint", service.entrypoint]
    for number, path in enumerate(paths):
        volume = make_volume(ctx, instance, lab.name, service.name, number)
        args += ["--volume", f"{volume}:{path}"]
    return [*args, service.image, *service.command]


def allowed_peers(ctx: Context, names: tuple[str, str]) -> list[str]:
    """The gateway of the front network, where published ports come from, and the lab network."""
    inner, front = names
    gateway = subnet = ""
    for network, wanted in ((front, "Gateway"), (inner, "Subnet")):
        found = ctx.engine.inspect("network", [network])
        value = text(next(iter(sequence(found[0] if found else {}, "IPAM", "Config")), {}), wanted)
        if wanted == "Gateway":
            gateway = value
        else:
            subnet = value
    if not gateway or not subnet:
        raise EngineError("the addresses of the networks of the lab could not be read")
    return [gateway, subnet]


def make_proxy(
    ctx: Context, instance: str, lab: Lab, forwards: tuple[Forward, ...], names: tuple[str, str]
) -> str:
    inner, front = names
    name = f"labwipe-{instance}-proxy"
    values = {**marks.labels(instance, lab.name, "proxy"), marks.PORT: str(forwards[0].host_port)}
    spec = ",".join(f"{f.listen_port}:{f.service}:{f.port}" for f in forwards)
    allow = ",".join(allowed_peers(ctx, names))
    args = [
        "create", "--name", name, *marks.label_args(values), "--network", front, "--dns", DNS,
        *limits(HELPER_MEMORY_MB, HELPER_CPUS, HELPER_PIDS),
        *hardening(), "--user", NOBODY, "--restart", "no", "--pull", "never",
        "--env", f"LABWIPE_FORWARD={spec}", "--env", f"LABWIPE_ALLOW={allow}",
    ]  # fmt: skip
    for forward in forwards:
        args += publish_args(forward.host_port, forward.listen_port)
    ctx.engine.call(*args, HELPER, "python", "-I", "-c", script("forward_script.py"))
    ctx.engine.call("network", "connect", "--alias", "proxy", inner, name)
    return name


def answers_http(port: int, path: str) -> bool:
    request = f"GET {path} HTTP/1.0\r\nHost: {LOOPBACK}\r\nConnection: close\r\n\r\n"
    try:
        with socket.create_connection((LOOPBACK, port), timeout=HTTP_WAIT) as sock:
            sock.settimeout(HTTP_WAIT)
            sock.sendall(request.encode("ascii"))
            return sock.recv(16).startswith(b"HTTP/")
    except OSError:
        return False


def failed_container(ctx: Context, instance: str) -> str | None:
    for item in ctx.engine.owned("container", instance):
        state = item.get("State")
        if isinstance(state, dict) and state.get("Running") is not True:
            name = str(item.get("Name", "?")).lstrip("/")
            tail = ctx.engine.call("logs", "--tail", LOG_LINES, str(item["Id"]), check=False)
            return f"{name} stopped: {(tail.out + tail.err).strip()[-400:]}"
    return None


def answers_tcp(port: int) -> bool:
    """The proxy closes at once when the lab is not up, so a connection that stays is a lab."""
    try:
        with socket.create_connection((LOOPBACK, port), timeout=HTTP_WAIT) as sock:
            sock.settimeout(TCP_WAIT)
            try:
                return sock.recv(1) != b""
            except TimeoutError:
                return True
    except OSError:
        return False


def answers(forward: Forward) -> bool:
    return (
        answers_http(forward.host_port, forward.path)
        if forward.path
        else answers_tcp(forward.host_port)
    )


def last_log(ctx: Context, instance: str) -> str:
    rows = []
    for item in ctx.engine.owned("container", instance):
        if labels_of(item).get(marks.ROLE) == "lab":
            tail = ctx.engine.call("logs", "--tail", LOG_LINES, str(item["Id"]), check=False)
            rows.append((tail.out + tail.err).strip()[-300:])
    return " | ".join(rows) or "no log"


def wait_until_ready(ctx: Context, instance: str, forwards: tuple[Forward, ...]) -> None:
    started = ctx.clock()
    while True:
        if all(answers(f) for f in forwards):
            return
        stopped = failed_container(ctx, instance)
        if stopped:
            raise EngineError(stopped)
        if ctx.clock() - started > READY_WAIT:
            raise EngineError(
                f"the lab did not answer within {READY_WAIT:.0f} s: {last_log(ctx, instance)}"
            )
        ctx.sleep(1.0)


def build(ctx: Context, lab: Lab, instance: str, ports: list[int]) -> tuple[Forward, ...]:
    forwards = tuple(
        Forward(ports[i], LISTEN_BASE + i, item.service, item.port, item.path)
        for i, item in enumerate(lab.publish)
    )
    names = make_networks(ctx, instance, lab.name)
    for service in lab.services:
        ctx.engine.call(*service_args(ctx, instance, lab, service, names[0]))
    make_proxy(ctx, instance, lab, forwards, names)
    containers = [f"labwipe-{instance}-{service.name}" for service in lab.services]
    ctx.engine.call("start", *containers, f"labwipe-{instance}-proxy")
    return forwards


def prepare(ctx: Context, lab: Lab) -> None:
    validate(lab)
    if ctx.facts.arch not in lab.arches:
        raise Refused(
            f"{lab.name} is only built for {' '.join(lab.arches)}, this engine is {ctx.facts.arch}"
        )
    if idle(ctx):
        ctx.state.save_baseline(snapshot(ctx))
    ensure_image(ctx, HELPER, "start")
    for service in lab.services:
        ensure_image(ctx, service.image, "start")


def start_lab(ctx: Context, lab: Lab, port: int | None = None, *, full: bool = False) -> Started:
    from labwipe.remove import remove_instance  # noqa: PLC0415

    prepare(ctx, lab)
    wanted = port or lab.port
    ports = free_ports(wanted, len(lab.publish))
    if ports[0] != wanted:
        ctx.say(f"port {wanted} is in use, using {ports[0]}")
    instance = marks.new_id()
    try:
        forwards = build(ctx, lab, instance, ports)
        wait_until_ready(ctx, instance, forwards)
        proof = prove(
            ctx.engine, Subject(instance, lab.name, forwards, full), HELPER, ctx.read_host
        )
    except BaseException:
        remove_instance(ctx, instance, keep_fetched=True)
        raise
    if not proof.ok:
        remove_instance(ctx, instance, keep_fetched=True)
        raise NotProven(proof)
    return Started(instance, lab.name, forwards, proof)
