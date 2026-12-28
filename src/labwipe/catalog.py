import re
from dataclasses import dataclass

from labwipe.engine import Refused

MAX_MEMORY_MB = 2048
MAX_CPUS = 3.0
MAX_PIDS = 1024
MAX_PORT = 65535
REF_PATTERN = re.compile(r"[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}|sha256:[0-9a-f]{64}")
NAME_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,30}")

HELPER = "python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e"
HELPER_SIZE_MB = 17
HELPER_MEMORY_MB = 64
HELPER_CPUS = 0.25
HELPER_PIDS = 64


@dataclass(frozen=True)
class Service:
    name: str
    image: str
    memory_mb: int
    cpus: float
    arches: tuple[str, ...] = ("arm64", "amd64")
    pids: int = 256
    env: tuple[tuple[str, str], ...] = ()
    command: tuple[str, ...] = ()
    entrypoint: str = ""
    user: str = ""
    caps: tuple[str, ...] = ()
    volumes: tuple[str, ...] = ()
    size_mb: int = 0


@dataclass(frozen=True)
class Publish:
    service: str
    port: int
    path: str = "/"


@dataclass(frozen=True)
class Lab:
    name: str
    kind: str
    services: tuple[Service, ...]
    publish: tuple[Publish, ...]
    port: int

    @property
    def size_mb(self) -> int:
        return sum(service.size_mb for service in self.services)

    @property
    def arches(self) -> tuple[str, ...]:
        shared = set(self.services[0].arches)
        for service in self.services[1:]:
            shared &= set(service.arches)
        return tuple(arch for arch in ("arm64", "amd64") if arch in shared)


def validate(lab: Lab) -> None:
    """A lab that breaks a limit is refused before anything is created."""
    if not NAME_PATTERN.fullmatch(lab.name):
        raise Refused(f"the lab name {lab.name!r} is not allowed")
    if not lab.services or not lab.publish:
        raise Refused(f"{lab.name}: a lab needs a service and a port to publish")
    names = [service.name for service in lab.services]
    if len(set(names)) != len(names) or not all(NAME_PATTERN.fullmatch(n) for n in names):
        raise Refused(f"{lab.name}: service names must be unique lowercase words")
    for service in lab.services:
        if REF_PATTERN.fullmatch(service.image) is None:
            raise Refused(
                f"{lab.name}: the image of {service.name} is not pinned by digest: {service.image}"
            )
        if service.cpus <= 0 or service.memory_mb <= 0 or not 0 < service.pids <= MAX_PIDS:
            raise Refused(f"{lab.name}: {service.name} has no usable limits")
    for service in lab.services:
        strings = [
            service.image,
            service.user,
            service.entrypoint,
            *service.command,
            *service.volumes,
        ]
        strings += [part for pair in service.env for part in pair]
        if any("\x00" in value for value in strings):
            raise Refused(f"{lab.name}: {service.name} has a value with a null byte")
    for item in lab.publish:
        if item.service not in names or not 0 < item.port <= MAX_PORT:
            raise Refused(f"{lab.name}: the published port {item.port} has no service")
    memory = sum(service.memory_mb for service in lab.services) + HELPER_MEMORY_MB
    cpus = sum(service.cpus for service in lab.services) + HELPER_CPUS
    if memory > MAX_MEMORY_MB or cpus > MAX_CPUS:
        raise Refused(
            f"{lab.name}: {memory} MB and {cpus:g} processors are over the limit of "
            f"{MAX_MEMORY_MB} MB and {MAX_CPUS:g}"
        )


LABS: tuple[Lab, ...] = (
    Lab(
        name="juice-shop",
        kind="web",
        port=18000,
        services=(
            Service(
                name="app",
                image="bkimminich/juice-shop@sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d",
                memory_mb=512,
                cpus=1.0,
                size_mb=119,
            ),
        ),
        publish=(Publish("app", 3000),),
    ),
    Lab(
        name="dvwa",
        kind="web, php",
        port=18002,
        services=(
            Service(
                name="app",
                image="ghcr.io/digininja/dvwa@sha256:563ed76f172b2199824bf02a091c22187f9b3771ad022a887979e0bf34ed9d1d",
                memory_mb=256,
                cpus=1.0,
                env=(("DB_SERVER", "db"),),
                caps=("CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "NET_BIND_SERVICE", "FOWNER"),
                size_mb=212,
            ),
            Service(
                name="db",
                image="mariadb@sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71",
                memory_mb=512,
                cpus=1.0,
                env=(
                    ("MYSQL_ROOT_PASSWORD", "dvwa"),
                    ("MYSQL_DATABASE", "dvwa"),
                    ("MYSQL_USER", "dvwa"),
                    ("MYSQL_PASSWORD", "p@ssw0rd"),
                ),
                caps=("CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER"),
                volumes=("/var/lib/mysql",),
                size_mb=105,
            ),
        ),
        publish=(Publish("app", 80),),
    ),
    Lab(
        name="vampi",
        kind="api",
        port=18001,
        services=(
            Service(
                name="app",
                image="erev0s/vampi@sha256:d3d562f8fc1660767228018cc9f48a26782321a3f142f319b13592061284bd71",
                memory_mb=256,
                cpus=1.0,
                size_mb=43,
            ),
        ),
        publish=(Publish("app", 5000),),
    ),
    Lab(
        name="webgoat",
        kind="web, java",
        port=18003,
        services=(
            Service(
                name="app",
                image="webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a",
                memory_mb=1024,
                cpus=2.0,
                pids=512,
                size_mb=303,
            ),
        ),
        publish=(Publish("app", 8080, "/WebGoat/login"),),
    ),
    Lab(
        name="dvga",
        kind="graphql",
        port=18004,
        services=(
            Service(
                name="app",
                image="dolevf/dvga@sha256:040aa33c199d99f3380c9ff9a1ee5d725e9abca7b189c63a35a2a73bda79c957",
                memory_mb=512,
                cpus=1.0,
                env=(("WEB_HOST", "0.0.0.0"), ("WEB_PORT", "5013")),  # noqa: S104
                arches=("amd64",),
                size_mb=419,
            ),
        ),
        publish=(Publish("app", 5013),),
    ),
)


def find(name: str) -> Lab | None:
    return next((lab for lab in LABS if lab.name == name), None)
