import json
import os
import platform
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from labwipe import marks
from labwipe.jsonview import sequence

MINIMUM_ENGINE = (28, 0)
DEFAULT_TIMEOUT = 120.0
ARCHITECTURES = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}


class EngineError(Exception):
    """Docker failed, or cannot be used."""


class Refused(Exception):  # noqa: N818
    """The request is refused before anything is changed."""


class Problems(Refused):
    """Several things are wrong at once, and each is told."""

    def __init__(self, rows: list[str]) -> None:
        super().__init__("; ".join(rows))
        self.rows = rows


@dataclass(frozen=True)
class Result:
    code: int
    out: str
    err: str


class Runner(Protocol):
    def __call__(self, args: Sequence[str], *, stdin: str | None, timeout: float) -> Result: ...


def subprocess_runner(args: Sequence[str], *, stdin: str | None, timeout: float) -> Result:
    env = {**os.environ, "DOCKER_CLI_HINTS": "false"}
    try:
        done = subprocess.run(
            ["docker", *args],
            input=stdin,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
        )
    except FileNotFoundError:
        raise EngineError("docker is not installed or not on the PATH") from None
    except subprocess.TimeoutExpired:
        raise EngineError(f"docker {args[0]} took longer than {timeout:.0f} s") from None
    return Result(done.returncode, done.stdout, done.stderr)


@dataclass(frozen=True)
class Facts:
    version: tuple[int, ...]
    version_text: str
    os: str
    arch: str
    engine_id: str
    warnings: tuple[str, ...] = ()


class Engine:
    def __init__(self, runner: Runner = subprocess_runner) -> None:
        self.runner = runner

    def call(
        self,
        *args: str,
        stdin: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        check: bool = True,
    ) -> Result:
        result = self.runner(args, stdin=stdin, timeout=timeout)
        if check and result.code != 0:
            first = next((row for row in result.err.splitlines() if row.strip()), "no message")
            raise EngineError(f"docker {args[0]} failed: {first.strip()[:300]}")
        return result

    def json(self, *args: str, timeout: float = DEFAULT_TIMEOUT) -> object:
        text = self.call(*args, timeout=timeout).out
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            raise EngineError(f"docker {args[0]} gave an answer that is not JSON") from None

    def facts(self) -> Facts:
        info = self.json("info", "--format", "{{json .}}")
        if not isinstance(info, dict):
            raise EngineError("docker info gave an unexpected answer")
        text = self.call("version", "--format", "{{.Server.Version}}").out.strip()
        return Facts(
            version=parse_version(text),
            version_text=text,
            os=str(info.get("OSType", "")),
            arch=ARCHITECTURES.get(str(info.get("Architecture", "")), ""),
            engine_id=str(info.get("ID", "")),
            warnings=tuple(str(row) for row in sequence(info, "Warnings")),
        )

    def endpoint_is_local(self) -> bool:
        host = os.environ.get("DOCKER_HOST")
        if host is None:
            context = self.call("context", "show").out.strip()
            host = self.call(
                "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"
            ).out.strip()
        return host.startswith(("unix://", "npipe://"))

    def ids(self, kind: str, *filters: str) -> list[str]:
        if kind == "volume":
            args = ["volume", "ls", "-q"]
        elif kind == "container":
            args = ["container", "ls", "-a", "-q", "--no-trunc"]
        else:
            args = ["network", "ls", "-q", "--no-trunc"]
        for item in filters:
            args += ["--filter", item]
        return [row for row in self.call(*args).out.splitlines() if row.strip()]

    def inspect(self, kind: str, ids: Sequence[str]) -> list[dict[str, object]]:
        if not ids:
            return []
        found = self.json(kind, "inspect", *ids)
        if not isinstance(found, list):
            raise EngineError(f"docker {kind} inspect gave an unexpected answer")
        return [item for item in found if isinstance(item, dict)]

    def owned(self, kind: str, instance: str | None = None) -> list[dict[str, object]]:
        """Objects with the labels of labwipe, judged again from the inspect of each."""
        wanted = marks.MARK if instance is None else f"{marks.ID}={instance}"
        found = []
        for item in self.inspect(kind, self.ids(kind, f"label={wanted}")):
            their = marks.instance_of(labels_of(item), name_of(item))
            if their is not None and instance in (None, their):
                found.append(item)
        return found

    def image_ids(self) -> list[str]:
        out = self.call("image", "ls", "-a", "-q", "--no-trunc").out
        return sorted({row.strip() for row in out.splitlines() if row.strip()})


def labels_of(item: dict[str, object]) -> dict[str, str]:
    config = item.get("Config")
    found = config.get("Labels") if isinstance(config, dict) else item.get("Labels")
    if not isinstance(found, dict):
        return {}
    return {str(key): str(value) for key, value in found.items()}


def name_of(item: dict[str, object]) -> str:
    return str(item.get("Name", "")).lstrip("/")


def object_id(kind: str, item: dict[str, object]) -> str:
    return str(item["Name"] if kind == "volume" else item["Id"])


def parse_version(text: str) -> tuple[int, ...]:
    match = re.match(r"(\d+)\.(\d+)", text.strip())
    if match is None:
        return ()
    return (int(match.group(1)), int(match.group(2)))


def host_architecture() -> str:
    return ARCHITECTURES.get(platform.machine().lower(), "")


def require_usable(engine: Engine) -> Facts:
    """Refuses an engine that cannot keep the promise, before anything is created."""
    if not engine.endpoint_is_local():
        raise Refused("the Docker engine must be on this computer (a unix socket or a pipe)")
    facts = engine.facts()
    if facts.os != "linux":
        raise Refused(f"only Linux containers are supported, this engine runs {facts.os or '?'}")
    if not facts.version or facts.version < MINIMUM_ENGINE:
        raise Refused(
            f"Docker Engine {facts.version_text or '?'} is too old: before 28.0 computers on "
            "the same network segment can reach ports published to 127.0.0.1. "
            "Update Docker Engine, or Docker Desktop to a version that has Engine 28.0 or newer"
        )
    for warning in facts.warnings:
        if "DOCKER_INSECURE_NO_IPTABLES_RAW" in warning:
            raise Refused(
                "this engine runs with DOCKER_INSECURE_NO_IPTABLES_RAW set, which opens ports "
                "published to 127.0.0.1 to the network. Unset it and restart Docker"
            )
    if not facts.arch or not facts.engine_id:
        raise Refused("the architecture or the id of the engine could not be read")
    return facts
