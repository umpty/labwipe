import json
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

import yaml

from labwipe.catalog import MAX_PORT, REF_PATTERN, Lab, Publish, Service, validate
from labwipe.context import Context
from labwipe.engine import EngineError, Problems, Refused
from labwipe.jsonview import mapping, sequence, text

FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
MAX_FILE = 1_000_000
MERGE_TAG = "tag:yaml.org,2002:merge"
WORD_TAG = "tag:yaml.org,2002:str"
MAX_SERVICES = 5
MEMORY_MB = 384
CPUS = 0.5
FIRST_PORT = 18100
CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID", "NET_BIND_SERVICE")
WORD = re.compile(r"[^a-z0-9]+")

OUTSIDE = "it reads files and servers outside the folder"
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
    "extends": OUTSIDE,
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


TOP_ALLOWED = frozenset(["services", "volumes", "networks", "name", "version"])
TOP_REFUSED = {"include": OUTSIDE, **{k: REFUSED[k] for k in ("secrets", "configs")}}
MERGE_DEPTH = 8


def pairs(node: yaml.Node, where: str, depth: int = 0) -> list[tuple[str, yaml.Node]]:
    """The keys of a mapping with their values, merge keys followed, every key a plain word."""
    if not isinstance(node, yaml.MappingNode) or depth > MERGE_DEPTH:
        raise Refused(f"{where} is not a mapping")
    found: list[tuple[str, yaml.Node]] = []
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode):
            raise Refused(f"{where} has a key that is not a word")
        if key.tag == MERGE_TAG and key.value == "<<":
            parts = value.value if isinstance(value, yaml.SequenceNode) else [value]
            for part in parts:
                found += pairs(part, where, depth + 1)
        elif key.tag == WORD_TAG:
            found.append((str(key.value), value))
        else:
            raise Refused(f"{where} has a key that is not a plain word")
    return found


READS_THINGS = frozenset(["include", "extends", "env_file", "secrets", "configs", "label_file"])


def judge_raw(data: bytes, name: str) -> list[str]:
    """Judges the parsed file, before docker sees it, by a list of what is allowed.

    Docker follows include and extends to other files and to servers while it reads the file,
    so what it would follow must be refused here, by the keys that the parser found and not by
    the way the text spells them. Keys that only make a lab unsafe, and that docker does not act
    on while it reads, are returned to be told together with the rest.
    """
    try:
        documents = list(yaml.compose_all(data, Loader=yaml.SafeLoader))
    except yaml.YAMLError, ValueError, UnicodeError, RecursionError:
        raise Refused(f"{name} is not a YAML file that labwipe can read") from None
    if len(documents) != 1 or documents[0] is None:
        raise Refused(f"{name} must hold exactly one document")
    rows: list[str] = []
    dangerous = False
    for key, value in pairs(documents[0], name):
        if key in TOP_REFUSED:
            rows.append(f"{name}: {key} is refused: {TOP_REFUSED[key]}")
            dangerous = True
        elif key not in TOP_ALLOWED and not key.startswith("x-"):
            rows.append(f"{name}: {key} is not understood")
            dangerous = True
        elif key == "services":
            for service, body in pairs(value, "services"):
                for item, _ in pairs(body, service):
                    row, risky = judge_key(service, item)
                    rows += [row] if row else []
                    dangerous = dangerous or risky
    if dangerous:
        raise Problems(rows)
    return rows


def judge_key(service: str, key: str) -> tuple[str, bool]:
    """The row for a key that is not allowed, and whether docker would act on it while reading."""
    if key in REFUSED:
        return f"{service}: {key} is refused: {REFUSED[key]}", key in READS_THINGS
    if key not in ALLOWED and key not in IGNORED and not key.startswith("x-"):
        return f"{service}: {key} is not understood", True
    return "", False


def check_raw(found: Path, folder: Path) -> list[str]:
    """Nothing outside the folder is read, and no server is asked, before this has passed."""
    if found.is_symlink() or found.resolve().parent != folder.resolve():
        raise Refused(f"{found.name} is a link or lies outside the folder")
    return judge_raw(found.read_bytes(), found.name)


def find_file(folder: Path) -> tuple[Path, list[str]]:
    if not folder.is_dir():
        raise Refused(f"{folder} is not a folder")
    for name in FILES:
        found = folder / name
        if found.is_symlink():
            raise Refused(f"{name} is a link or lies outside the folder")
        if found.is_file():
            if found.stat().st_size > MAX_FILE:
                raise Refused(f"{found.name} is larger than {MAX_FILE} bytes")
            return found, check_raw(found, folder)
    raise Refused(f"there is no {' or '.join(FILES)} in {folder}")


def read_model(ctx: Context, folder: Path) -> tuple[dict[str, object], list[str]]:
    file, rows = find_file(folder)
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
    return model, rows


def lab_name(model: dict[str, object], folder: Path) -> str:
    name = WORD.sub("-", (text(model, "name") or folder.resolve().name).lower()).strip("-")
    name = ("x-" + name) if name[:1].isdigit() else name
    if not name:
        raise Refused("no usable name for this environment")
    return name[:30].rstrip("-")


def check_top_level(model: dict[str, object], rows: list[str]) -> dict[str, dict[str, object]]:
    rows += [
        f"the top level key {key} is not supported"
        for key in model
        if key not in TOP_ALLOWED and not key.startswith("x-")
    ]
    for name, network in mapping(model, "networks").items():
        body = mapping(network)
        if (
            name != "default"
            or body.get("external")
            or body.get("driver_opts")
            or body.get("driver") not in (None, "bridge")
        ):
            rows.append(f"the network {name} is not supported: a lab has one network of its own")
    volumes = {}
    for name, volume in mapping(model, "volumes").items():
        body = mapping(volume)
        if (
            body.get("external")
            or body.get("driver_opts")
            or body.get("driver") not in (None, "local")
        ):
            rows.append(f"the volume {name} is not supported: only plain local volumes")
        volumes[name] = body
    return volumes


def environment_of(name: str, raw: object, rows: list[str]) -> tuple[tuple[str, str], ...]:
    """The pairs of an environment. Every pair that is wrong adds a row, so all are told at once."""
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, list):
        for entry in (str(item) for item in raw):
            if "=" not in entry:
                rows.append(f"{name}: environment {entry} takes its value from this computer")
                continue
            key, _, value = entry.partition("=")
            pairs.append((key, value))
    elif isinstance(raw, dict):
        for key, value in raw.items():
            if value is None:
                rows.append(f"{name}: environment {key} takes its value from this computer")
                continue
            pairs.append((str(key), str(value)))
    for key, value in pairs:
        if "$" in value:
            rows.append(f"{name}: environment {key} uses a variable, which is not supported")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            rows.append(f"{name}: {key!r} is not a name of an environment variable")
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
    name: str,
    raw: list[object],
    known: dict[str, dict[str, object]],
    used: set[str],
    rows: list[str],
) -> tuple[str, ...]:
    paths = []
    for item in raw:
        entry = mapping(item)
        kind = text(entry, "type")
        if kind != "volume":
            rows.append(
                f"{name}: a {kind or 'strange'} mount is refused, only named volumes are allowed"
            )
            continue
        source = text(entry, "source")
        target = text(entry, "target")
        problems = len(rows)
        if source not in known:
            rows.append(f"{name}: the volume {source or '?'} is not declared")
        elif source in used:
            rows.append(f"{name}: the volume {source} is shared, which is not supported")
        if mapping(entry, "volume").get("subpath"):
            rows.append(f"{name}: a subpath of a volume is not supported")
        if not target.startswith("/"):
            rows.append(f"{name}: {target!r} is not an absolute path")
        if len(rows) == problems:
            used.add(source)
            paths.append(target)
    return tuple(paths)


def ports_of(name: str, raw: list[object], rows: list[str]) -> list[int]:
    found = []
    for item in raw:
        entry = mapping(item)
        if text(entry, "protocol") not in ("tcp", ""):
            continue
        target = entry.get("target")
        if not isinstance(target, int) or not 0 < target <= MAX_PORT:
            rows.append(f"{name}: the port {target!r} is not a number from 1 to {MAX_PORT}")
            continue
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


def needs_a_decision(name: str, ref: str, *, pin_tags: bool) -> None:
    if not REF_PATTERN.fullmatch(ref) and not pin_tags:
        raise Refused(
            f"{name}: the image {ref} is not pinned by digest; "
            "write it as name@sha256:digest, or use --pin-tags to take the digest it has now"
        )


def pin(ctx: Context, name: str, ref: str) -> str:
    if REF_PATTERN.fullmatch(ref):
        return ref
    digest = read_digest(ctx, ref)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise Refused(f"{name}: the digest of {ref} could not be read")
    repository = re.sub(r":[^:/]*$", "", ref.split("@", maxsplit=1)[0])
    pinned = f"{repository}@{digest}"
    if not REF_PATTERN.fullmatch(pinned):
        raise Refused(f"{name}: the image name {ref} is not usable")
    ctx.say(f"pinned {ref} to {digest}")
    return pinned


def check_processor(ctx: Context, name: str, ref: str) -> None:
    """Says by name, before anything is pulled, that an image has no build for this processor."""
    if ref.startswith("sha256:"):
        return
    result = ctx.engine.call("buildx", "imagetools", "inspect", "--raw", ref, check=False)
    try:
        index = json.loads(result.out) if result.code == 0 else None
    except ValueError:
        index = None
    builds = sorted(
        {
            f"{text(item, 'platform', 'os')}/{text(item, 'platform', 'architecture')}"
            for item in sequence(index, "manifests")
            if text(item, "platform", "os") == "linux"
        }
    )
    here = f"linux/{ctx.facts.arch}"
    if builds and here not in builds:
        image = ref.split("@", maxsplit=1)[0]
        raise Refused(f"{name}: the image {image} has no build for {here}, only {' '.join(builds)}")


@dataclass
class Declared:
    volumes: dict[str, dict[str, object]]
    used: set[str]
    pin_tags: bool


def attempt[T](rows: list[str], check: Callable[[], T], fallback: T) -> T:
    try:
        return check()
    except Refused as error:
        rows.append(str(error))
        return fallback


def service_of(
    ctx: Context, name: str, body: dict[str, object], declared: Declared, rows: list[str]
) -> tuple[Service, list[int]]:
    for key in body:
        row, _ = judge_key(name, key)
        if row:
            rows.append(row)
        elif key in LIMITS:
            ctx.say(f"{name}: {key} is ignored, labwipe sets the limits")
        elif key in TOLD:
            ctx.say(f"{name}: {key} is ignored")
    image = text(body, "image")
    if not image:
        rows.append(f"{name}: there is no image")
    else:
        attempt(rows, lambda: needs_a_decision(name, image, pin_tags=declared.pin_tags), None)
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name):
        rows.append(f"{name}: a service name must be lowercase letters, digits and dashes")
    no_words: tuple[str, ...] = ()
    ports = ports_of(name, sequence(body, "ports"), rows)
    entry = attempt(rows, lambda: words(name, "entrypoint", body.get("entrypoint")), no_words)
    command = attempt(rows, lambda: words(name, "command", body.get("command")), no_words)
    env = environment_of(name, body.get("environment"), rows)
    user = attempt(rows, lambda: plain(name, "user", text(body, "user")), "")
    volumes = volume_paths(name, sequence(body, "volumes"), declared.volumes, declared.used, rows)
    service = Service(
        name=name,
        image=image,
        memory_mb=MEMORY_MB,
        cpus=CPUS,
        env=env,
        command=(*entry[1:], *command),
        entrypoint=entry[0] if entry else "",
        user=user,
        caps=CAPS,
        volumes=volumes,
    )
    return service, ports


def resolve_images(ctx: Context, lab: Lab) -> Lab:
    """Pins tags and looks at the processors. This asks registries, so it comes last."""
    rows: list[str] = []
    services = []
    for service in lab.services:
        pinned = attempt(rows, partial(pin, ctx, service.name, service.image), service.image)
        services.append(replace(service, image=pinned))
        attempt(rows, partial(check_processor, ctx, service.name, pinned), None)
    if rows:
        raise Problems(rows)
    return replace(lab, services=tuple(services))


def load(ctx: Context, folder: Path, *, pin_tags: bool) -> Lab:
    """A lab made from a compose file. Whatever would weaken the isolation is refused, by name.

    Every problem that can be found without asking a registry is told at once.
    """
    model, rows = read_model(ctx, folder)
    known = check_top_level(model, rows)
    services = mapping(model, "services")
    if not services or len(services) > MAX_SERVICES:
        rows.append(f"a lab has 1 to {MAX_SERVICES} services, this has {len(services)}")
    made, published = [], []
    declared = Declared(known, set(), pin_tags)
    for name, body in services.items():
        service, ports = service_of(ctx, name, mapping(body), declared, rows)
        made.append(service)
        published += [Publish(name, port, "") for port in ports]
    if not published and services:
        rows.append("no service publishes a TCP port, so there is nothing to open")
    name = attempt(rows, lambda: lab_name(model, folder), "")
    if rows:
        raise Problems(list(dict.fromkeys(rows)))
    lab = Lab(name, "imported", tuple(made), tuple(published), FIRST_PORT)
    lab = resolve_images(ctx, lab)
    validate(lab)
    return lab
