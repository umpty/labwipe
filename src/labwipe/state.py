import contextlib
import fcntl
import hashlib
import json
import os
import platform
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from labwipe.engine import EngineError


@dataclass(frozen=True)
class Pulled:
    """An image that labwipe pulled itself, so that labwipe may remove it."""

    ref: str
    via: str
    size: int
    at: float = 0.0

    @property
    def pending(self) -> bool:
        """A pull that was started and not seen to finish."""
        return self.size == 0

    def as_json(self) -> dict[str, object]:
        return {"ref": self.ref, "via": self.via, "size": self.size, "at": self.at}


@dataclass(frozen=True)
class Baseline:
    containers: frozenset[str]
    networks: frozenset[str]
    volumes: frozenset[str]
    images: frozenset[str]

    def as_json(self) -> dict[str, object]:
        return {
            "containers": sorted(self.containers),
            "networks": sorted(self.networks),
            "volumes": sorted(self.volumes),
            "images": sorted(self.images),
        }


def state_root() -> Path:
    given = os.environ.get("XDG_STATE_HOME")
    if given and Path(given).is_absolute():
        return Path(given) / "labwipe"
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / "labwipe"
    return Path.home() / ".local" / "state" / "labwipe"


class State:
    """What labwipe keeps for one engine: the images it pulled and the state from before."""

    def __init__(self, engine_id: str, root: Path | None = None) -> None:
        digest = hashlib.sha256(engine_id.encode()).hexdigest()[:16]
        self.directory = (root or state_root()) / digest
        self.images_file = self.directory / "images.json"
        self.baseline_file = self.directory / "baseline.json"

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(self.directory / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            raise EngineError("another labwipe is running on this engine") from None
        try:
            yield
        finally:
            os.close(descriptor)
            self.tidy()

    def _write(self, target: Path, value: object) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=self.directory, prefix=".new-")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            Path(name).replace(target)
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise

    def _read(self, source: Path) -> object | None:
        try:
            found: object = json.loads(source.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except OSError, ValueError:
            raise EngineError(
                f"the state file {source} cannot be read; remove it by hand"
            ) from None
        return found

    def pulled(self) -> list[Pulled]:
        found = self._read(self.images_file)
        if not isinstance(found, list):
            return []
        return [
            Pulled(str(row["ref"]), str(row["via"]), int(row["size"]), float(row.get("at", 0)))
            for row in found
            if isinstance(row, dict) and {"ref", "via", "size"} <= row.keys()
        ]

    def save_pulled(self, images: list[Pulled]) -> None:
        if images:
            self._write(self.images_file, [image.as_json() for image in images])
        else:
            self.images_file.unlink(missing_ok=True)

    def baseline(self) -> Baseline | None:
        found = self._read(self.baseline_file)
        if not isinstance(found, dict):
            return None
        try:
            return Baseline(
                frozenset(map(str, found["containers"])),
                frozenset(map(str, found["networks"])),
                frozenset(map(str, found["volumes"])),
                frozenset(map(str, found["images"])),
            )
        except KeyError, TypeError:
            return None

    def save_baseline(self, baseline: Baseline) -> None:
        self._write(self.baseline_file, baseline.as_json())

    def forget_baseline(self) -> None:
        self.baseline_file.unlink(missing_ok=True)

    def tidy(self) -> None:
        """Removes the directory of this engine when nothing is kept in it."""
        if self.images_file.exists() or self.baseline_file.exists():
            return
        (self.directory / "lock").unlink(missing_ok=True)
        for leftover in self.directory.glob(".new-*"):
            leftover.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            self.directory.rmdir()
            self.directory.parent.rmdir()
