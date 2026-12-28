import errno
import json
import selectors
import socket
import struct
import sys
import threading
import time

REFUSED = {errno.ECONNREFUSED, errno.ECONNRESET}
UNREACHABLE = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ENETDOWN,
    errno.EHOSTDOWN,
    errno.EADDRNOTAVAIL,
}
KEPT = 40
DNS_WAIT = 1.0
RESOLVE_WAIT = 6.0
CONTROL_WAIT = 3.0


def family_of(address: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def classify(code: int) -> str:
    if code == 0:
        return "open"
    if code in REFUSED:
        return "refused"
    if code in UNREACHABLE:
        return "unreachable"
    return "other"


def scan(
    targets: list[tuple[str, str, int]], timeout: float, concurrency: int, deadline: float
) -> dict[str, object]:
    """Connects to every target. Returns what answered, and says when it ran out of time."""
    selector = selectors.DefaultSelector()
    counts = {"open": 0, "refused": 0, "unreachable": 0, "timeout": 0, "other": 0}
    opened: list[list[object]] = []
    refused: list[list[object]] = []
    waiting: dict[socket.socket, tuple[tuple[str, str, int], float]] = {}
    queue = iter(targets)
    tried = 0
    exhausted = False
    stop_at = time.monotonic() + deadline

    def record(target: tuple[str, str, int], outcome: str) -> None:
        counts[outcome] += 1
        row: list[object] = [target[0], target[1], target[2]]
        if outcome == "open":
            opened.append(row)
        elif outcome == "refused" and len(refused) < KEPT:
            refused.append(row)

    def finish(sock: socket.socket, outcome: str) -> None:
        target, _ = waiting.pop(sock)
        selector.unregister(sock)
        sock.close()
        record(target, outcome)

    while True:
        now = time.monotonic()
        while not exhausted and len(waiting) < concurrency and now < stop_at:
            target = next(queue, None)
            if target is None:
                exhausted = True
                break
            tried += 1
            sock = socket.socket(family_of(target[1]), socket.SOCK_STREAM)
            sock.setblocking(False)
            code = sock.connect_ex((target[1], target[2]))
            if code in (0, errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                waiting[sock] = (target, now)
                selector.register(sock, selectors.EVENT_WRITE, data=sock)
            else:
                sock.close()
                record(target, classify(code))
        if not waiting and (exhausted or now >= stop_at):
            break
        for key, _ in selector.select(timeout=0.05):
            ready: socket.socket = key.data
            finish(ready, classify(ready.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)))
        now = time.monotonic()
        for sock, (_, started) in list(waiting.items()):
            if now - started > timeout:
                finish(sock, "timeout")
    selector.close()
    complete = exhausted and tried == len(targets)
    return {
        "tried": tried,
        "wanted": len(targets),
        "complete": complete,
        "counts": counts,
        "open": opened,
        "refused": refused,
    }


def resolve(host: str) -> list[str]:
    found: list[str] = []

    def work() -> None:
        try:
            for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                address = str(item[4][0])
                if address not in found:
                    found.append(address)
        except OSError:
            return

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(RESOLVE_WAIT)
    return list(found)


def dns_query(name: str) -> bytes:
    header = struct.pack(">HHHHHH", 0x1A2B, 0x0100, 1, 0, 0, 0)
    body = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    return header + body + struct.pack(">HH", 1, 1)


def ask_dns(label: str, address: str, port: int = 53) -> dict[str, object]:
    """Sends a DNS question over UDP and sees whether anything answers."""
    sock = socket.socket(family_of(address), socket.SOCK_DGRAM)
    sock.settimeout(DNS_WAIT)
    try:
        sock.sendto(dns_query("example.com"), (address, port))
        data, _ = sock.recvfrom(512)
        answered = len(data) >= 12  # noqa: PLR2004
    except OSError:
        answered = False
    finally:
        sock.close()
    return {"label": label, "address": address, "answered": answered}


def control(spec: dict[str, object]) -> dict[str, object]:
    """Proves that this probe can connect when something listens."""
    if spec.get("kind") == "tcp":
        host, port = str(spec["host"]), int(str(spec["port"]))
        try:
            socket.create_connection((host, port), timeout=CONTROL_WAIT).close()
        except OSError as error:
            return {"ok": False, "detail": f"{host}:{port} {error.strerror or error}"}
        return {"ok": True, "detail": f"{host}:{port}"}
    own = socket.gethostbyname(socket.gethostname())
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.bind((own, 0))
        server.listen(1)
        port = server.getsockname()[1]
        socket.create_connection((own, port), timeout=CONTROL_WAIT).close()
    except OSError as error:
        return {"ok": False, "detail": f"{own} {error.strerror or error}"}
    finally:
        server.close()
    return {"ok": True, "detail": own}


def run(config: dict[str, object]) -> dict[str, object]:
    targets: list[tuple[str, str, int]] = []
    unresolved: list[str] = []
    groups = config.get("groups", [])
    assert isinstance(groups, list)  # noqa: S101
    for group in groups:
        for host in group["hosts"]:
            addresses = [host] if is_address(host) else resolve(host)
            if not addresses:
                unresolved.append(host)
            for address in addresses:
                targets.extend((group["label"], address, int(port)) for port in group["ports"])
    answer: dict[str, object] = {"control": control(dict(config.get("control", {})))}  # type: ignore[call-overload]  # json
    answer["scan"] = scan(
        targets,
        float(str(config.get("timeout", 0.6))),
        int(str(config.get("concurrency", 400))),
        float(str(config.get("deadline", 100))),
    )
    answer["unresolved"] = unresolved
    udp = config.get("udp", [])
    assert isinstance(udp, list)  # noqa: S101
    answer["udp"] = [
        ask_dns(item["label"], item["address"], int(item.get("port", 53))) for item in udp
    ]
    names = config.get("names", [])
    assert isinstance(names, list)  # noqa: S101
    answer["names"] = {str(name): resolve(str(name)) for name in names}
    return answer


def is_address(text: str) -> bool:
    try:
        socket.inet_pton(family_of(text), text)
    except OSError:
        return False
    return True


def main() -> None:
    config = json.load(sys.stdin)
    json.dump(run(config), sys.stdout)


if __name__ == "__main__":
    main()
