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


def name_matches(role: str, name: str, instance: str) -> bool:
    """Whether the name is exactly one that labwipe gives to an object of this role."""
    base = f"labwipe-{instance}-"
    patterns = {
        "lab": base + r"[a-z][a-z0-9-]*",
        "proxy": base + "proxy",
        "probe": base + "probe-[0-9a-f]{6}",
        "lab-network": base + "lab",
        "front-network": base + "front",
        "probe-network": base + "probe",
        "volume": base + r"[a-z][a-z0-9-]*-v[0-9]+",
    }
    pattern = patterns.get(role)
    return pattern is not None and re.fullmatch(pattern, name.lstrip("/")) is not None


def instance_of(found: dict[str, str], name: str) -> str | None:
    """The instance id of an object, only when its labels are complete and its name is ours.

    Labels alone are not enough: an image made with docker commit carries them on, and so
    does everything started from it.
    """
    instance = found.get(ID, "")
    role = found.get(ROLE, "")
    if found.get(MARK) != "1" or not is_id(instance) or role not in ROLES:
        return None
    return instance if name_matches(role, name, instance) else None
