import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from labwipe.catalog import MAX_PORT, REF_PATTERN, Lab, Publish, Service, validate
from labwipe.context import Context
from labwipe.engine import EngineError, Refused
from labwipe.jsonview import mapping, sequence, text

FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
MAX_FILE = 1_000_000
MAX_SERVICES = 5
MEMORY_MB = 384
CPUS = 0.5
FIRST_PORT = 18100
CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID", "NET_BIND_SERVICE")
WORD = re.compile(r"[^a-z0-9]+")

REFUSED = {
    "privileged": "a privileged container is not isolated",
    "cap_add": "capabilities are fixed by labwipe",
    "devices": "devices of this computer are not given to a lab",
    "pid": "a lab does not share process ids",
    "ipc": "a lab does not share memory with others",
    "uts": "a lab does not share the host name",
    "userns_mode": "a lab does not choose its user namespace",
    "network_mode": "a lab has the network of labwipe only",
    "security_opt": "security options are fixed by labwipe",
    "sysctls": "kernel settings are not changed",
    "volumes_from": "volumes of other containers are not shared",
    "build": "an image that is built here is not pinned by digest",
    "secrets": "secrets are not supported",
    "configs": "configs are not supported",
    "env_file": "files are not read into a lab",
    "extra_hosts": "names of hosts are not added",
    "dns": "the way of names is fixed by labwipe",
    "dns_search": "the way of names is fixed by labwipe",
    "dns_opt": "the way of names is fixed by labwipe",
    "cgroup_parent": "limits are fixed by labwipe",
    "runtime": "the runtime is the one of the engine",
    "group_add": "groups are not added",
    "tmpfs": "not supported",
    "working_dir": "not supported",
    "external_links": "links to other containers are not allowed",
    "links": "links to other containers are not allowed",
}
IGNORED = frozenset(
    [
        "restart",
        "container_name",
        "networks",
        "depends_on",
        "healthcheck",
        "labels",
        "stdin_open",
        "tty",
        "init",
        "read_only",
        "pull_policy",
        "logging",
        "deploy",
        "mem_limit",
        "memswap_limit",
        "cpus",
        "cpu_shares",
        "pids_limit",
        "mem_reservation",
        "stop_grace_period",
        "stop_signal",
        "platform",
        "expose",
        "cap_drop",
        "profiles",
        "hostname",
        "domainname",
    ]
)
LIMITS = frozenset(
    ["deploy", "mem_limit", "memswap_limit", "cpus", "cpu_shares", "pids_limit", "mem_reservation"]
)
TOLD = frozenset(["platform", "hostname", "domainname"])
ALLOWED = frozenset(["image", "environment", "command", "entrypoint", "user", "ports", "volumes"])


READS_OUTSIDE = re.compile(r"""(^|[\s{,\[-])["']?(include|extends)["']?\s*:""")


def check_raw(found: Path, folder: Path) -> None:
    """Looks at the file before docker does: include and extends read other files and servers."""
    if found.is_symlink() or found.resolve().parent != folder.resolve():
        raise Refused(f"{found.name} is a link or lies outside the folder")
    for row in found.read_text(encoding="utf-8", errors="replace").splitlines():
        if row.lstrip().startswith("#"):
            continue
        match = READS_OUTSIDE.search(row)
        if match:
            raise Refused(
                f"{found.name} uses {match.group(2)}, which reads files and servers outside it"
            )


def find_file(folder: Path) -> Path:
    if not folder.is_dir():
        raise Refused(f"{folder} is not a folder")
    for name in FILES:
        found = folder / name
        if found.is_file() or found.is_symlink():
            if found.stat().st_size > MAX_FILE:
                raise Refused(f"{found.name} is larger than {MAX_FILE} bytes")
            check_raw(found, folder)
            return found
    raise Refused(f"there is no {' or '.join(FILES)} in {folder}")


def read_model(ctx: Context, folder: Path) -> dict[str, object]:
    file = find_file(folder)
    result = ctx.engine.call(
        "compose", "--project-directory", str(folder), "--file", str(file),
        "config", "--format", "json", "--no-interpolate",
    )  # fmt: skip
    try:
        model = json.loads(result.out)
    except ValueError:
        raise EngineError("docker compose gave an answer that is not JSON") from None
    if not isinstance(model, dict):
        raise EngineError("docker compose gave an unexpected answer")
    return model


def lab_name(model: dict[str, object], folder: Path) -> str:
    name = WORD.sub("-", (text(model, "name") or folder.resolve().name).lower()).strip("-")
    name = ("x-" + name) if name[:1].isdigit() else name
    if not name:
        raise Refused("no usable name for this environment")
    return name[:30].rstrip("-")


def refuse_top_level(model: dict[str, object]) -> dict[str, dict[str, object]]:
    for key in model:
        if key not in {"name", "services", "volumes", "networks", "version"}:
            raise Refused(f"the top level key {key} is not supported")
    for name, network in mapping(model, "networks").items():
        body = mapping(network)
        if (
            name != "default"
            or body.get("external")
            or body.get("driver_opts")
            or body.get("driver") not in (None, "bridge")
        ):
            raise Refused(f"the network {name} is not supported: a lab has one network of its own")
    volumes = {}
    for name, volume in mapping(model, "volumes").items():
        body = mapping(volume)
        if (
            body.get("external")
            or body.get("driver_opts")
            or body.get("driver") not in (None, "local")
        ):
            raise Refused(f"the volume {name} is not supported: only plain local volumes")
        volumes[name] = body
    return volumes


def environment_of(name: str, raw: object) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, list):
        entries = [str(item) for item in raw]
        for entry in entries:
            if "=" not in entry:
                raise Refused(f"{name}: environment {entry} takes its value from this computer")
            key, _, value = entry.partition("=")
            pairs.append((key, value))
    elif isinstance(raw, dict):
        for key, value in raw.items():
            if value is None:
                raise Refused(f"{name}: environment {key} takes its value from this computer")
            pairs.append((str(key), str(value)))
    for key, value in pairs:
        if "$" in value:
            raise Refused(f"{name}: environment {key} uses a variable, which is not supported")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise Refused(f"{name}: {key!r} is not a name of an environment variable")
    return tuple(pairs)


def plain(name: str, key: str, value: str) -> str:
    if "$" in value:
        raise Refused(f"{name}: {key} uses a variable, which is not supported")
    return value


def words(name: str, key: str, raw: object) -> tuple[str, ...]:
    if raw is None or raw == "":
        return ()
    if "$" in json.dumps(raw):
        raise Refused(f"{name}: {key} uses a variable, which is not supported")
    if isinstance(raw, list):
        return tuple(str(item) for item in raw)
    if isinstance(raw, str):
        try:
            return tuple(shlex.split(raw))
        except ValueError:
            raise Refused(f"{name}: {key} cannot be split into words") from None
    raise Refused(f"{name}: {key} has an unexpected form")


def volume_paths(
    name: str, raw: list[object], known: dict[str, dict[str, object]], used: set[str]
) -> tuple[str, ...]:
    paths = []
    for item in raw:
        entry = mapping(item)
        kind = text(entry, "type")
        if kind != "volume":
            raise Refused(
                f"{name}: a {kind or 'strange'} mount is refused, only named volumes are allowed"
            )
        source = text(entry, "source")
        if source not in known:
            raise Refused(f"{name}: the volume {source or '?'} is not declared")
        if source in used:
            raise Refused(f"{name}: the volume {source} is shared, which is not supported")
        if mapping(entry, "volume").get("subpath"):
            raise Refused(f"{name}: a subpath of a volume is not supported")
        used.add(source)
        target = text(entry, "target")
        if not target.startswith("/"):
            raise Refused(f"{name}: {target!r} is not an absolute path")
        paths.append(target)
    return tuple(paths)


def ports_of(name: str, raw: list[object], notes: list[str]) -> list[int]:
    found = []
    for item in raw:
        entry = mapping(item)
        if text(entry, "protocol") not in ("tcp", ""):
            notes.append(f"{name}: a {text(entry, 'protocol')} port is not published")
            continue
        target = entry.get("target")
        if not isinstance(target, int) or not 0 < target <= MAX_PORT:
            raise Refused(f"{name}: a port has no usable number")
        found.append(target)
    return found


def read_digest(ctx: Context, ref: str) -> str:
    """The digest of a tag, from the manifest as json, or from the full text of older buildx."""
    out = ctx.engine.call(
        "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"
    ).out
    try:
        return text(json.loads(out), "digest")
    except ValueError:
        found = re.search(r"^Digest:\s+(\S+)\s*$", out, re.MULTILINE)
        return found.group(1) if found else ""


def pin(ctx: Context, name: str, ref: str, *, pin_tags: bool) -> str:
    if REF_PATTERN.fullmatch(ref):
        return ref
    if not pin_tags:
        raise Refused(
            f"{name}: the image {ref} is not pinned by digest; "
            "write it as name@sha256:digest, or use --pin-tags to take the digest it has now"
        )
    digest = read_digest(ctx, ref)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise EngineError(f"the digest of {ref} could not be read")
    repository = re.sub(r":[^:/]*$", "", ref.split("@", maxsplit=1)[0])
    pinned = f"{repository}@{digest}"
    if not REF_PATTERN.fullmatch(pinned):
        raise Refused(f"{name}: the image name {ref} is not usable")
    ctx.say(f"pinned {ref} to {digest}")
    return pinned


@dataclass
class Declared:
    volumes: dict[str, dict[str, object]]
    used: set[str]
    pin_tags: bool


def service_of(
    ctx: Context, name: str, body: dict[str, object], declared: Declared
) -> tuple[Service, list[int]]:
    for key in body:
        if key in REFUSED:
            raise Refused(f"{name}: {key} is refused: {REFUSED[key]}")
        if key not in ALLOWED and key not in IGNORED:
            raise Refused(f"{name}: {key} is not understood")
    for key in body:
        if key in LIMITS:
            ctx.say(f"{name}: {key} is ignored, labwipe sets the limits")
        elif key in TOLD:
            ctx.say(f"{name}: {key} is ignored")
    image = text(body, "image")
    if not image:
        raise Refused(f"{name}: there is no image")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name):
        raise Refused(f"{name}: a service name must be lowercase letters, digits and dashes")
    ports = ports_of(name, sequence(body, "ports"), [])
    entry = words(name, "entrypoint", body.get("entrypoint"))
    service = Service(
        name=name,
        image=pin(ctx, name, image, pin_tags=declared.pin_tags),
        memory_mb=MEMORY_MB,
        cpus=CPUS,
        env=environment_of(name, body.get("environment")),
        command=(*entry[1:], *words(name, "command", body.get("command"))),
        entrypoint=entry[0] if entry else "",
        user=plain(name, "user", text(body, "user")),
        caps=CAPS,
        volumes=volume_paths(name, sequence(body, "volumes"), declared.volumes, declared.used),
    )
    return service, ports


def load(ctx: Context, folder: Path, *, pin_tags: bool) -> Lab:
    """A lab made from a compose file. Whatever would weaken the isolation is refused, by name."""
    model = read_model(ctx, folder)
    known = refuse_top_level(model)
    services = mapping(model, "services")
    if not services or len(services) > MAX_SERVICES:
        raise Refused(f"a lab has 1 to {MAX_SERVICES} services, this has {len(services)}")
    made, published = [], []
    declared = Declared(known, set(), pin_tags)
    for name, body in services.items():
        service, ports = service_of(ctx, name, mapping(body), declared)
        made.append(service)
        published += [Publish(name, port, "") for port in ports]
    if not published:
        raise Refused("no service publishes a TCP port, so there is nothing to open")
    lab = Lab(lab_name(model, folder), "imported", tuple(made), tuple(published), FIRST_PORT)
    validate(lab)
    return lab
