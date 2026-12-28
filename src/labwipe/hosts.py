import ipaddress
import json
import socket
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass

COMMAND_WAIT = 10.0
Command = Callable[[list[str]], str | None]


@dataclass(frozen=True)
class HostView:
    """The addresses of this computer on the local network, and its routers."""

    addresses: tuple[str, ...]
    routers: tuple[str, ...]
    unread: tuple[str, ...]


def command(args: list[str]) -> str | None:
    try:
        done = subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=COMMAND_WAIT,
            check=False,
        )
    except OSError, subprocess.TimeoutExpired:
        return None
    return done.stdout if done.returncode == 0 else None


def usable(text: str) -> str | None:
    """The address written plainly, when it is one that other computers could use."""
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
    ):
        return None
    return str(address)


def from_ip_json(text: str) -> list[str]:
    try:
        interfaces = json.loads(text)
    except ValueError:
        return []
    found = []
    for interface in interfaces if isinstance(interfaces, list) else []:
        for item in interface.get("addr_info", []) if isinstance(interface, dict) else []:
            address = usable(str(item.get("local", ""))) if isinstance(item, dict) else None
            if address:
                found.append(address)
    return found


def from_ifconfig(text: str) -> list[str]:
    found = []
    for row in text.splitlines():
        parts = row.split()
        if len(parts) >= 2 and parts[0] in ("inet", "inet6"):  # noqa: PLR2004
            address = usable(parts[1])
            if address:
                found.append(address)
    return found


def routers_from_ip_json(text: str) -> list[str]:
    try:
        routes = json.loads(text)
    except ValueError:
        return []
    found = []
    for route in routes if isinstance(routes, list) else []:
        address = usable(str(route.get("gateway", ""))) if isinstance(route, dict) else None
        if address:
            found.append(address)
    return found


def router_from_route(text: str) -> list[str]:
    for row in text.splitlines():
        key, _, value = row.strip().partition(":")
        if key == "gateway":
            address = usable(value.strip())
            return [address] if address else []
    return []


def outbound() -> list[str]:
    """The address this computer would use to leave. Nothing is sent."""
    found = []
    for family, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 9))
                address = usable(str(sock.getsockname()[0]))
        except OSError:
            continue
        if address:
            found.append(address)
    return found


def unique(items: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def read_host(run: Command = command, platform: str = sys.platform) -> HostView:
    addresses: list[str] = []
    routers: list[str] = []
    unread: list[str] = []
    if platform == "darwin":
        shown = run(["ifconfig", "-a"])
        addresses += from_ifconfig(shown) if shown is not None else []
        for family in ("-inet", "-inet6"):
            route = run(["route", "-n", "get", family, "default"])
            routers += router_from_route(route) if route is not None else []
        if shown is None:
            unread.append("the addresses of this computer (ifconfig)")
    else:
        shown = run(["ip", "-j", "addr", "show"])
        addresses += from_ip_json(shown) if shown is not None else []
        for flag in ("-4", "-6"):
            route = run(["ip", "-j", flag, "route", "show", "default"])
            routers += routers_from_ip_json(route) if route is not None else []
        if shown is None:
            unread.append("the addresses of this computer (ip addr)")
    addresses += outbound()
    return HostView(unique(addresses), unique(routers), tuple(unread))
