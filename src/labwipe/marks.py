import re
import secrets

MARK = "org.umpty.labwipe"
ID = "org.umpty.labwipe.id"
LAB = "org.umpty.labwipe.lab"
ROLE = "org.umpty.labwipe.role"
PORT = "org.umpty.labwipe.port"

ID_PATTERN = re.compile(r"[0-9a-f]{8}")
ROLES = ("lab", "proxy", "probe", "lab-network", "front-network", "probe-network", "volume")


def new_id() -> str:
    return secrets.token_hex(4)


def is_id(text: str) -> bool:
    return ID_PATTERN.fullmatch(text) is not None


def labels(instance: str, lab: str, role: str) -> dict[str, str]:
    if not is_id(instance) or role not in ROLES:
        raise ValueError("bad label")
    return {MARK: "1", ID: instance, LAB: lab, ROLE: role}


def label_args(values: dict[str, str]) -> list[str]:
    return [item for key, value in values.items() for item in ("--label", f"{key}={value}")]


def instance_of(found: dict[str, str]) -> str | None:
    """The instance id of an object, only when its labels are complete."""
    instance = found.get(ID, "")
    if found.get(MARK) != "1" or not is_id(instance) or found.get(ROLE) not in ROLES:
        return None
    return instance
