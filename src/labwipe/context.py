import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from labwipe.engine import Engine, Facts
from labwipe.hosts import HostView, read_host
from labwipe.output import note
from labwipe.state import State

PS_WAIT = 10


def read_processes() -> list[str]:
    """The command lines of the processes here. Raises OSError when they cannot be read."""
    try:
        done = subprocess.run(
            ["ps", "-axo", "args="],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise OSError("ps took too long") from None
    if done.returncode != 0:
        raise OSError("ps failed")
    return done.stdout.splitlines()


@dataclass
class Context:
    engine: Engine
    facts: Facts
    state: State
    read_host: Callable[[], HostView] = read_host
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], float] = time.time
    processes: Callable[[], list[str]] = read_processes
    say: Callable[[str], None] = field(default=note)
