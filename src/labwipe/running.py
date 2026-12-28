from dataclasses import dataclass

from labwipe import marks
from labwipe.context import Context
from labwipe.engine import labels_of
from labwipe.jsonview import mapping, sequence, text
from labwipe.proof import LOOPBACK, Forward


@dataclass(frozen=True)
class Instance:
    instance: str
    lab: str
    forwards: tuple[Forward, ...]
    running: bool

    def urls(self) -> list[str]:
        return [f"http://{LOOPBACK}:{forward.host_port}" for forward in self.forwards]


def forwards_of(proxy: dict[str, object]) -> tuple[Forward, ...]:
    """What the proxy forwards, read back from the engine and not from labwipe's memory."""
    spec = ""
    for entry in sequence(proxy, "Config", "Env"):
        if isinstance(entry, str) and entry.startswith("LABWIPE_FORWARD="):
            spec = entry.split("=", 1)[1]
    bindings = mapping(proxy, "HostConfig", "PortBindings")
    found = []
    for item in spec.split(",") if spec else []:
        listen, service, port = item.split(":")
        published = sequence(bindings, f"{listen}/tcp")
        host = text(published[0], "HostPort") if published else ""
        if host.isdigit():
            found.append(Forward(int(host), int(listen), service, int(port), "/"))
    return tuple(found)


def instances(ctx: Context) -> list[Instance]:
    found = []
    containers = ctx.engine.owned("container")
    for item in containers:
        labels = labels_of(item)
        if labels.get(marks.ROLE) != "proxy":
            continue
        mine = [c for c in containers if labels_of(c).get(marks.ID) == labels[marks.ID]]
        running = all(mapping(c, "State").get("Running") is True for c in mine)
        found.append(
            Instance(labels[marks.ID], labels.get(marks.LAB, ""), forwards_of(item), running)
        )
    return sorted(found, key=lambda one: (one.lab, one.instance))
