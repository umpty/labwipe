import json

from labwipe import hosts

IP_ADDR = json.dumps(
    [
        {
            "ifname": "lo",
            "addr_info": [
                {"family": "inet", "local": "127.0.0.1"},
                {"family": "inet6", "local": "::1"},
            ],
        },
        {
            "ifname": "eth0",
            "addr_info": [
                {"family": "inet", "local": "192.168.1.44"},
                {"family": "inet6", "local": "2001:db8::44"},
                {"family": "inet6", "local": "fe80::1"},
            ],
        },
    ]
)
IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP> mtu 1500
\tinet6 fe80::1c2b%en0 prefixlen 64 scopeid 0xb
\tinet 192.168.1.44 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 2001:db8::44 prefixlen 64 autoconf
\tinet 169.254.1.1 netmask 0xffff0000
"""


def test_reads_linux_addresses_and_leaves_out_loopback_and_link_local() -> None:
    assert hosts.from_ip_json(IP_ADDR) == ["192.168.1.44", "2001:db8::44"]


def test_reads_mac_addresses() -> None:
    assert hosts.from_ifconfig(IFCONFIG) == ["192.168.1.44", "2001:db8::44"]


def test_reads_routers() -> None:
    assert hosts.routers_from_ip_json('[{"dst": "default", "gateway": "192.168.1.1"}]') == [
        "192.168.1.1"
    ]
    assert hosts.router_from_route(
        "   route to: default\n    gateway: 192.168.1.1\n  interface: en0"
    ) == ["192.168.1.1"]
    assert hosts.router_from_route("gateway: link#4") == []


def test_garbage_gives_nothing_and_no_error() -> None:
    assert hosts.from_ip_json("not json") == []
    assert hosts.from_ip_json('{"a": 1}') == []
    assert hosts.from_ip_json('[1, {"addr_info": [3]}]') == []
    assert hosts.routers_from_ip_json("[") == []
    assert hosts.routers_from_ip_json('[5, {"gateway": "bad"}]') == []
    assert hosts.from_ifconfig("inet\ninet6 not-an-address") == []


def test_the_outbound_address_is_found_without_sending() -> None:
    assert all(hosts.usable(address) for address in hosts.outbound())


def runner(answers: dict[str, str | None]):  # type: ignore[no-untyped-def]
    def run(args: list[str]) -> str | None:
        return answers.get(" ".join(args))

    return run


def test_reads_a_linux_host() -> None:
    view = hosts.read_host(
        runner(
            {
                "ip -j addr show": IP_ADDR,
                "ip -j -4 route show default": '[{"gateway": "192.168.1.1"}]',
                "ip -j -6 route show default": None,
            }
        ),
        "linux",
    )
    assert {"192.168.1.44", "2001:db8::44"} <= set(view.addresses)
    assert view.routers == ("192.168.1.1",)
    assert view.unread == ()


def test_reads_a_mac() -> None:
    view = hosts.read_host(
        runner({"ifconfig -a": IFCONFIG, "route -n get -inet default": "gateway: 192.168.1.1"}),
        "darwin",
    )
    assert "192.168.1.44" in view.addresses
    assert view.routers == ("192.168.1.1",)


def test_says_what_could_not_be_read() -> None:
    assert hosts.read_host(runner({}), "linux").unread == (
        "the addresses of this computer (ip addr)",
    )
    assert hosts.read_host(runner({}), "darwin").unread == (
        "the addresses of this computer (ifconfig)",
    )


def test_a_missing_command_gives_none() -> None:
    assert hosts.command(["/nonexistent/command"]) is None
    assert hosts.command(["false"]) is None
    assert hosts.command(["echo", "hi"]) == "hi\n"
