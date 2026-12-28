import json
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from labwipe import probe_script


@contextmanager
def listener() -> Iterator[int]:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    try:
        yield int(sock.getsockname()[1])
    finally:
        sock.close()


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_sees_an_open_port_and_a_closed_one() -> None:
    gone = closed_port()
    with listener() as port:
        found = probe_script.scan([("a", "127.0.0.1", port), ("b", "127.0.0.1", gone)], 1.0, 10, 20)
    assert found["open"] == [["a", "127.0.0.1", port]]
    assert found["refused"] == [["b", "127.0.0.1", gone]]
    assert found["complete"] is True
    assert found["counts"] == {"open": 1, "refused": 1, "unreachable": 0, "timeout": 0, "other": 0}


def test_every_port_is_tried_and_counted_with_few_sockets_at_once() -> None:
    gone = closed_port()
    targets = [("x", "127.0.0.1", gone)] * 300
    found = probe_script.scan(targets, 1.0, 7, 20)
    assert found["tried"] == 300
    assert found["counts"]["refused"] == 300  # type: ignore[index]
    assert len(found["refused"]) == probe_script.KEPT  # type: ignore[arg-type]


def test_says_when_it_ran_out_of_time() -> None:
    gone = closed_port()
    found = probe_script.scan([("x", "127.0.0.1", gone)] * 5, 1.0, 10, 0)
    assert found["complete"] is False
    assert found["tried"] == 0


def test_an_address_that_cannot_be_reached_counts_as_unreachable_or_timeout() -> None:
    found = probe_script.scan([("x", "203.0.113.9", 80)], 0.3, 10, 5)
    counts = found["counts"]
    assert counts["open"] == 0  # type: ignore[index]
    assert counts["unreachable"] + counts["timeout"] + counts["other"] == 1  # type: ignore[index]


def test_a_unreachable_error_is_classified() -> None:
    import errno

    assert probe_script.classify(errno.ENETUNREACH) == "unreachable"
    assert probe_script.classify(errno.ECONNREFUSED) == "refused"
    assert probe_script.classify(0) == "open"
    assert probe_script.classify(errno.EPERM) == "other"


def test_the_control_proves_that_a_connection_can_be_made() -> None:
    with listener() as port:
        assert (
            probe_script.control({"kind": "tcp", "host": "127.0.0.1", "port": port})["ok"] is True
        )
    gone = closed_port()
    failed = probe_script.control({"kind": "tcp", "host": "127.0.0.1", "port": gone})
    assert failed["ok"] is False
    assert str(gone) in str(failed["detail"])


def test_the_self_control_listens_and_connects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_script.socket, "gethostbyname", lambda _name: "127.0.0.1")
    assert probe_script.control({"kind": "self"})["ok"] is True


def test_the_self_control_fails_when_the_address_is_not_ours(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(probe_script.socket, "gethostbyname", lambda _name: "203.0.113.9")
    assert probe_script.control({"kind": "self"})["ok"] is False


def test_names_that_do_not_resolve_give_nothing() -> None:
    assert probe_script.resolve("nothing.invalid") == []
    assert probe_script.resolve("localhost")


def test_a_dns_question_is_well_formed_and_an_answer_is_seen() -> None:
    query = probe_script.dns_query("example.com")
    assert query[12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def answer() -> None:
        data, peer = server.recvfrom(512)
        server.sendto(data + b"\x00" * 16, peer)

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    assert probe_script.ask_dns("x", "127.0.0.1", port)["answered"] is True
    thread.join(2)
    server.close()
    silent = closed_port()
    assert probe_script.ask_dns("x", "127.0.0.1", silent)["answered"] is False


def test_run_reads_a_whole_configuration() -> None:
    gone = closed_port()
    with listener() as port:
        answer = probe_script.run(
            {
                "control": {"kind": "tcp", "host": "127.0.0.1", "port": port},
                "groups": [
                    {"label": "g", "hosts": ["127.0.0.1", "nothing.invalid"], "ports": [port, gone]}
                ],
                "udp": [],
                "names": ["nothing.invalid"],
                "timeout": 1,
                "deadline": 10,
            }
        )
    assert answer["unresolved"] == ["nothing.invalid"]
    assert answer["names"] == {"nothing.invalid": []}
    assert answer["scan"]["open"] == [["g", "127.0.0.1", port]]  # type: ignore[index]
    json.dumps(answer)


def test_an_address_is_told_from_a_name() -> None:
    assert probe_script.is_address("10.0.0.1")
    assert probe_script.is_address("2606:4700:4700::1111")
    assert not probe_script.is_address("host.docker.internal")


def test_main_reads_stdin_and_writes_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    config = {"control": {"kind": "tcp", "host": "127.0.0.1", "port": closed_port()}, "groups": []}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(config)))
    probe_script.main()
    out = json.loads(capsys.readouterr().out)
    assert out["control"]["ok"] is False
    assert out["scan"]["complete"] is True
