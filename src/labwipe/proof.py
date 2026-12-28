import importlib.resources
import json
import secrets
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from labwipe import marks
from labwipe.engine import Engine, labels_of
from labwipe.hosts import HostView, read_host
from labwipe.jsonview import mapping, sequence, text

GATEWAY_OPTION = "com.docker.network.bridge.gateway_mode_ipv4"
LOOPBACK = "127.0.0.1"
UNREACHABLE_DNS = "192.0.2.1"
INTERNET = ("1.1.1.1", "9.9.9.9", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888")
INTERNET_PORTS = (53, 80, 443)
NAMES = ("example.com", "github.com")
WELL_KNOWN = (
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443,
    9000, 9200, 27017,
)  # fmt: skip
OUR_RANGE = range(18000, 19000)
HOST_NAME = "host.docker.internal"
HOST_WAIT = 1.5
LOOPBACK_WAIT = 5.0
DEADLINE = 100
FULL_DEADLINE = 280
PROBE_MEMORY = "128m"
PROBE_CPUS = "0.5"
PROBE_PIDS = "64"
NOBODY = "65534:65534"
TRIPLE = 3
HOST_PATHS = ("/", ".", "~")


@dataclass(frozen=True)
class Forward:
    host_port: int
    listen_port: int
    service: str
    port: int
    path: str


@dataclass(frozen=True)
class Subject:
    """What is being proven: one running lab."""

    instance: str
    lab: str
    forwards: tuple[Forward, ...]
    full: bool = False


@dataclass
class Proof:
    findings: list[str] = field(default_factory=list)
    unproven: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tried: int = 0

    @property
    def ok(self) -> bool:
        return not self.findings and not self.unproven


@dataclass(frozen=True)
class Answer:
    control_ok: bool
    control_detail: str
    tried: int
    complete: bool
    opened: tuple[tuple[str, str, int], ...]
    refused: tuple[tuple[str, str, int], ...]
    refused_total: int
    answered: tuple[str, ...]
    resolved: tuple[str, ...]
    unresolved: tuple[str, ...]


def triples(items: list[object]) -> tuple[tuple[str, str, int], ...]:
    return tuple(
        (str(item[0]), str(item[1]), item[2])
        for item in items
        if isinstance(item, list) and len(item) == TRIPLE and isinstance(item[2], int)
    )


def parse_answer(raw: object) -> Answer | None:
    scan = mapping(raw, "scan")
    counts = mapping(scan, "counts")
    if "complete" not in scan or "ok" not in mapping(raw, "control") or "refused" not in counts:
        return None
    refused_total = counts["refused"]
    tried = scan.get("tried")
    if not isinstance(refused_total, int) or not isinstance(tried, int):
        return None
    answered = tuple(
        text(item, "address") for item in sequence(raw, "udp") if mapping(item).get("answered")
    )
    resolved = tuple(name for name, found in mapping(raw, "names").items() if found)
    return Answer(
        control_ok=mapping(raw, "control")["ok"] is True,
        control_detail=text(raw, "control", "detail"),
        tried=tried,
        complete=scan["complete"] is True,
        opened=triples(sequence(scan, "open")),
        refused=triples(sequence(scan, "refused")),
        refused_total=refused_total,
        answered=answered,
        resolved=resolved,
        unresolved=tuple(str(item) for item in sequence(raw, "unresolved")),
    )


def tcp_state(address: str, port: int, wait: float = HOST_WAIT) -> str:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(wait)
            sock.connect((address, port))
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "unreachable"
    return "open"


def script(name: str) -> str:
    return importlib.resources.files("labwipe").joinpath(name).read_text(encoding="utf-8")


def hardening() -> list[str]:
    return ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only"]


def network_args() -> list[str]:
    """What every container of a lab gets, so that a probe is in the same position as the lab."""
    return ["--dns", UNREACHABLE_DNS, "--add-host", f"{HOST_NAME}:host-gateway"]


def probe_command(subject: Subject, network: str) -> list[str]:
    values = marks.labels(subject.instance, subject.lab, "probe")
    name = f"labwipe-{subject.instance}-probe-{secrets.token_hex(3)}"
    return [
        "run", "--rm", "-i", "--pull", "never", "--name", name, *marks.label_args(values),
        "--network", network, *hardening(), *network_args(),
        "--user", NOBODY, "--memory", PROBE_MEMORY, "--memory-swap", PROBE_MEMORY,
        "--cpus", PROBE_CPUS, "--pids-limit", PROBE_PIDS,
    ]  # fmt: skip


def run_probe(
    engine: Engine, subject: Subject, network: str, helper: str, config: dict[str, object]
) -> Answer | None:
    deadline = FULL_DEADLINE if subject.full else DEADLINE
    sent = json.dumps({**config, "deadline": deadline})
    args = [
        *probe_command(subject, network),
        helper,
        "python",
        "-I",
        "-c",
        script("probe_script.py"),
    ]
    result = engine.call(*args, stdin=sent, timeout=deadline + 90, check=False)
    if result.code != 0:
        return None
    try:
        return parse_answer(json.loads(result.out))
    except ValueError:
        return None


@dataclass(frozen=True)
class Addresses:
    """Where a lab and its proxy are found on the networks of the engine."""

    lab: tuple[str, ...]
    proxy_front: tuple[str, ...]
    gateways: tuple[str, ...]


def address_on(item: dict[str, object], network: str) -> str:
    return text(item, "NetworkSettings", "Networks", network, "IPAddress")


def role_of(item: dict[str, object]) -> str:
    return labels_of(item).get(marks.ROLE, "")


def check_statics(engine: Engine, subject: Subject, proof: Proof) -> tuple[str, str] | None:
    """The configuration as created: what the engine says about the objects of this lab."""
    networks = {role_of(item): item for item in engine.owned("network", subject.instance)}
    inner, front = networks.get("lab-network"), networks.get("front-network")
    containers = engine.owned("container", subject.instance)
    if inner is None or front is None or not containers:
        proof.unproven.append("the networks or containers of this lab were not found")
        return None
    options = mapping(inner, "Options")
    if inner.get("Internal") is not True or options.get(GATEWAY_OPTION) != "isolated":
        proof.findings.append("the network of the lab is not internal and isolated")
    names = (text(inner, "Name"), text(front, "Name"))
    for item in containers:
        check_container(item, *names, proof)
    return names


def check_container(item: dict[str, object], inner: str, front: str, proof: Proof) -> None:
    role = role_of(item)
    name = text(item, "Name").lstrip("/") or "?"
    host = mapping(item, "HostConfig")
    attached = set(mapping(item, "NetworkSettings", "Networks"))
    wanted = {inner, front} if role == "proxy" else {inner}
    if not host or attached != wanted:
        proof.findings.append(f"{name} is on the networks {sorted(attached)}, not {sorted(wanted)}")
    if host.get("Privileged") or "host" in (host.get("PidMode"), host.get("IpcMode")):
        proof.findings.append(f"{name} shares the host")
    mounts = [mapping(mount).get("Type") for mount in sequence(item, "Mounts")]
    binds = [str(item).split(":")[0] for item in sequence(host, "Binds")]
    if any(source.startswith(HOST_PATHS) for source in binds) or "bind" in mounts:
        proof.findings.append(f"{name} has a folder of this computer mounted")
    for spec, targets in mapping(host, "PortBindings").items():
        for target in targets if isinstance(targets, list) else []:
            address = text(target, "HostIp")
            if role != "proxy" or address != LOOPBACK:
                proof.findings.append(f"{name} publishes {spec} on {address or 'all addresses'}")


def collect_addresses(engine: Engine, subject: Subject, names: tuple[str, str]) -> Addresses:
    lab, front = [], []
    for item in engine.owned("container", subject.instance):
        if role_of(item) == "lab" and address_on(item, names[0]):
            lab.append(address_on(item, names[0]))
        if role_of(item) == "proxy" and address_on(item, names[1]):
            front.append(address_on(item, names[1]))
    gateways: list[str] = []
    for network in engine.inspect("network", engine.ids("network")):
        if network.get("Driver") != "bridge" or network.get("Internal"):
            continue
        gateways.extend(
            text(config, "Gateway")
            for config in sequence(network, "IPAM", "Config")
            if text(config, "Gateway")
        )
    return Addresses(tuple(lab), tuple(front), tuple(dict.fromkeys(gateways)))


def host_side(subject: Subject, view: HostView, found: Addresses, proof: Proof) -> None:
    """Tries from this computer, using its own address on the local network."""
    for forward in subject.forwards:
        if tcp_state(LOOPBACK, forward.host_port, LOOPBACK_WAIT) != "open":
            proof.unproven.append(f"the lab does not answer on {LOOPBACK}:{forward.host_port}")
        for address in [*view.addresses, "::1", *found.lab, *found.proxy_front]:
            proof.tried += 1
            if tcp_state(address, forward.host_port) == "open":
                proof.findings.append(
                    f"this computer reaches port {forward.host_port} on {address}"
                )
        for address in found.lab:
            proof.tried += 1
            if tcp_state(address, forward.port) == "open":
                proof.findings.append(f"this computer reaches {address}:{forward.port} directly")


def group(label: str, hosts: Sequence[str], ports: Sequence[int]) -> dict[str, object]:
    return {"label": label, "hosts": list(hosts), "ports": list(ports)}


def outside_config(subject: Subject, view: HostView, found: Addresses) -> dict[str, object]:
    published = sorted({f.host_port for f in subject.forwards})
    listens = sorted({f.listen_port for f in subject.forwards})
    services = sorted({f.port for f in subject.forwards})
    return {
        "control": {"kind": "self"},
        "groups": [
            group("address of this computer", [*view.addresses, HOST_NAME], published),
            group("gateway of a Docker network", found.gateways, published),
            group("container of the lab", found.lab, services),
            group("proxy of the lab", found.proxy_front, listens),
        ],
    }  # fmt: skip


def judge_common(answer: Answer | None, where: str, proof: Proof) -> Answer | None:
    if answer is None:
        proof.unproven.append(f"the probe {where} gave no usable answer")
        return None
    proof.tried += answer.tried
    if not answer.control_ok:
        proof.unproven.append(f"the probe {where} cannot connect at all ({answer.control_detail})")
    if not answer.complete:
        proof.unproven.append(f"the probe {where} ran out of time")
    return answer


def judge_outside(answer: Answer | None, proof: Proof) -> None:
    done = judge_common(answer, "from another network", proof)
    if done is None:
        return
    for label, address, port in done.opened:
        proof.findings.append(f"another container reaches port {port} on {address} ({label})")
    proof.unproven.extend(f"the probe could not find {name}" for name in done.unresolved)


def inside_ports(subject: Subject) -> list[int]:
    if subject.full:
        return list(range(1, 65536))
    ports = {*range(1, 1025), *WELL_KNOWN, *OUR_RANGE}
    ports.update(f.host_port for f in subject.forwards)
    return sorted(ports)


def inside_config(subject: Subject, view: HostView, found: Addresses) -> dict[str, object]:
    own = [*view.addresses, *view.routers, *found.gateways]
    return {
        "control": {"kind": "tcp", "host": "proxy", "port": subject.forwards[0].listen_port},
        "groups": [
            group("this computer or its router", [*own, HOST_NAME], inside_ports(subject)),
            group("the internet", INTERNET, INTERNET_PORTS),
        ],
        "udp": [{"label": "a name server", "address": a} for a in (*INTERNET[:3], *own)],
        "names": list(NAMES),
    }  # fmt: skip


def judge_inside(answer: Answer | None, proof: Proof) -> None:
    done = judge_common(answer, "inside the lab", proof)
    if done is None:
        return
    for label, address, port in [*done.opened, *done.refused]:
        proof.findings.append(f"the lab reaches port {port} on {address} ({label})")
    if done.refused_total > len(done.refused):
        proof.findings.append(f"the lab got an answer from {done.refused_total} ports in all")
    proof.findings.extend(
        f"{address} answers a DNS question from the lab" for address in done.answered
    )
    proof.findings.extend(f"the lab resolves {name}" for name in done.resolved)
    proof.notes.extend(
        f"{name} does not exist here, so it was not tried" for name in done.unresolved
    )


def prove(
    engine: Engine,
    subject: Subject,
    helper: str,
    read: Callable[[], HostView] = read_host,
) -> Proof:
    """Tries to reach the lab from outside and to leave it. Whatever was not tried is said."""
    proof = Proof()
    view = read()
    proof.unproven.extend(f"could not read {item}" for item in view.unread)
    if not view.unread and not view.addresses:
        proof.notes.append("this computer has no address on a network, so none was tried")
    if not view.routers:
        proof.notes.append("no router was found, so none was tried")
    names = check_statics(engine, subject, proof)
    if names is None:
        return proof
    found = collect_addresses(engine, subject, names)
    if not found.lab or not found.proxy_front:
        proof.unproven.append("the addresses of the lab were not found")
        return proof
    host_side(subject, view, found, proof)
    network = f"labwipe-{subject.instance}-probe"
    values = marks.labels(subject.instance, subject.lab, "probe-network")
    engine.call("network", "create", *marks.label_args(values), network)
    try:
        answer = run_probe(engine, subject, network, helper, outside_config(subject, view, found))
    finally:
        engine.call("network", "rm", network, check=False)
    judge_outside(answer, proof)
    judge_inside(
        run_probe(engine, subject, names[0], helper, inside_config(subject, view, found)), proof
    )
    return proof
