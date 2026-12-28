import time
from collections.abc import Callable
from dataclasses import dataclass, field

from labwipe.engine import Engine, Facts
from labwipe.hosts import HostView, read_host
from labwipe.output import note
from labwipe.state import State


@dataclass
class Context:
    engine: Engine
    facts: Facts
    state: State
    read_host: Callable[[], HostView] = read_host
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], float] = time.time
    say: Callable[[str], None] = field(default=note)
