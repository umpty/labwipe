"""A neighbour on the same network as the computer that runs labwipe tries to reach a lab.

The computer is a docker-in-docker container (Docker 28 or 29, as the argument says), the
neighbour a second container on the same outer network that adds routes through it. The engine
is run with each setting that weakens the firewall, and the firewall is flushed after a start.
Whatever labwipe says, the neighbour must reach nothing. Needs a Linux worker with Docker.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

CLI = str(Path(sys.executable).with_name("labwipe"))
HELPER = "python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e"
NETWORK = "lwn-outer"
DIND = "lwn-dind"
NEIGHBOUR = "lwn-neighbour"
ROOT = Path("/tmp/lwn")  # noqa: S108
LAB_PORT = 18001
CONTROL = 19999
SETTINGS = ("default", "no-raw", "direct-routing", "nat-unprotected", "raw-flushed")
ASK = (
    "import socket,sys\n"
    "for item in sys.argv[1:]:\n"
    " host,port=item.rsplit(':',1)\n"
    " s=socket.socket(); s.settimeout(3)\n"
    " try:\n"
    "  s.connect((host,int(port)))\n"
    "  s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n')\n"
    "  data=s.recv(64)\n"
    "  print('OPEN' if data.startswith(b'HTTP/') else 'shut', item, data[:20])\n"
    " except OSError as e:\n"
    "  print('closed',item,e.errno)\n"
    " finally:\n"
    "  s.close()\n"
)


def say(text: str) -> None:
    sys.stdout.write(f"{text}\n")
    sys.stdout.flush()


def sh(
    *args: str, check: bool = True, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(args, capture_output=True, text=True, check=False, timeout=900, env=env)
    if check and done.returncode != 0:
        raise SystemExit(f"FAILED {' '.join(args)}\n{done.stdout}\n{done.stderr}")
    return done


def inside(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return sh("docker", "exec", DIND, *args, check=check)


def in_the_engine_network(*command: str) -> subprocess.CompletedProcess[str]:
    """A command in the network of the engine, as on the computer that has the engine."""
    work = str(Path(CLI).parents[3])
    python = os.environ.get("UV_PYTHON_INSTALL_DIR") or str(
        Path(sys.executable).resolve().parents[2]
    )
    prefix = [
        "docker", "run", "--rm", "--network", f"container:{DIND}", "--memory", "512m",
        "-v", f"{work}:{work}", "-v", f"{python}:{python}:ro",
        "-v", "/usr/bin/docker:/usr/bin/docker:ro", "-v", f"{ROOT}/run:/var/run",
        "-e", "DOCKER_HOST=unix:///var/run/docker.sock", "-e", "XDG_STATE_HOME=/tmp/state",
        "lwn-runner",
    ]  # fmt: skip
    return subprocess.run(
        [*prefix, *command], capture_output=True, text=True, check=False, timeout=1500
    )


def labwipe(*args: str) -> subprocess.CompletedProcess[str]:
    code = "import sys; from labwipe.cli import main; sys.exit(main())"
    done = in_the_engine_network(sys.executable, "-I", "-c", code, *args)
    if done.returncode == 255:
        say(
            in_the_engine_network(
                "sh", "-c", f"ls -l {sys.executable}; ls -lL {sys.executable}"
            ).stdout
        )
    say(f"$ labwipe {' '.join(args)}  ->  {done.returncode}\n{done.stdout}{done.stderr}".rstrip())
    return done


def engine(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DOCKER_HOST": f"unix://{ROOT}/run/docker.sock"}
    return sh("docker", *args, check=check, env=env)


def clean() -> None:
    sh("docker", "rm", "-f", NEIGHBOUR, DIND, check=False)
    sh("docker", "network", "rm", NETWORK, check=False)
    sh("sudo", "rm", "-rf", str(ROOT), check=False)


def start_engine(version: str, setting: str) -> str:
    (ROOT / "run").mkdir(parents=True)
    daemon: dict[str, object] = {}
    extra: list[str] = []
    env = ["-e", "DOCKER_TLS_CERTDIR="]
    if setting == "no-raw":
        env += ["-e", "DOCKER_INSECURE_NO_IPTABLES_RAW=1"]
    if setting == "direct-routing":
        daemon["allow-direct-routing"] = True
    if setting == "nat-unprotected":
        daemon["default-network-opts"] = {
            "bridge": {"com.docker.network.bridge.gateway_mode_ipv4": "nat-unprotected"}
        }
    (ROOT / "daemon.json").write_text(json.dumps(daemon))
    sh("docker", "network", "create", NETWORK)
    sh(
        "docker", "run", "-d", "--privileged", "--name", DIND, "--network", NETWORK,
        "--memory", "3g", "--cpus", "2", *env,
        "-v", f"{ROOT}/run:/var/run", "-v", f"{ROOT}/daemon.json:/etc/docker/daemon.json",
        f"docker:{version}-dind", *extra,
    )  # fmt: skip
    for _ in range(60):
        if inside("docker", "info", check=False).returncode == 0:
            inside("chmod", "666", "/var/run/docker.sock")
            break
        time.sleep(1)
    for _ in range(10):
        if engine("info", check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        say(sh("docker", "logs", "--tail", "40", DIND, check=False).stdout)
        say(sh("docker", "logs", "--tail", "40", DIND, check=False).stderr)
        raise SystemExit("FAILED the engine in the container did not start")
    inside("sysctl", "-w", "net.ipv4.conf.all.route_localnet=1")
    return sh(
        "docker",
        "inspect",
        "-f",
        '{{(index .NetworkSettings.Networks "' + NETWORK + '").IPAddress}}',
        DIND,
    ).stdout.strip()


def ask(targets: list[str]) -> list[str]:
    done = sh("docker", "exec", NEIGHBOUR, "python", "-I", "-c", ASK, *targets)
    say("\n".join(done.stdout.splitlines()))
    return [row for row in done.stdout.splitlines() if row.startswith("OPEN")]


def start_neighbour(dind_ip: str) -> None:
    sh(
        "docker", "run", "-d", "--name", NEIGHBOUR, "--network", NETWORK, "--cap-add", "NET_ADMIN",
        "--memory", "128m", "--pull", "never", HELPER, "sleep", "600",
    )  # fmt: skip
    sh(
        "docker",
        "exec",
        NEIGHBOUR,
        "ip",
        "rule",
        "add",
        "pref",
        "100",
        "to",
        "127.0.0.1",
        "lookup",
        "100",
    )
    sh(
        "docker",
        "exec",
        NEIGHBOUR,
        "ip",
        "route",
        "add",
        "127.0.0.1/32",
        "via",
        dind_ip,
        "dev",
        "eth0",
        "table",
        "100",
    )


def lab_addresses() -> dict[str, str]:
    """Where the lab and its proxy are inside the engine: the places the neighbour will try."""
    found: dict[str, str] = {}
    for name, key in (("proxy", "front"), ("app", "lab")):
        row = engine("ps", "-q", "--filter", f"name=labwipe-.*-{name}$").stdout.split()
        if not row:
            continue
        data = json.loads(engine("inspect", row[0]).stdout)[0]
        for network, body in data["NetworkSettings"]["Networks"].items():
            if network.endswith(key):
                found[name] = body["IPAddress"]
                found[f"{name}-subnet-gateway"] = body["Gateway"]
    return found


def neighbour_targets(places: dict[str, str]) -> list[str]:
    targets = [f"127.0.0.1:{LAB_PORT}"]
    for name, port in (("proxy", 9000), ("app", 5000)):
        if name in places:
            targets.append(f"{places[name]}:{port}")
    return targets


def route_to_lab_networks(dind_ip: str, places: dict[str, str]) -> None:
    for address in places.values():
        network = address.rsplit(".", 1)[0] + ".0/24"
        sh(
            "docker",
            "exec",
            NEIGHBOUR,
            "ip",
            "route",
            "replace",
            network,
            "via",
            dind_ip,
            check=False,
        )


def prove(version: str, setting: str) -> None:
    say(f"=== Docker {version}, setting {setting}")
    clean()
    try:
        dind_ip = start_engine(version, setting)
        engine("pull", "--quiet", HELPER)
        start_neighbour(dind_ip)
        engine(
            "run",
            "-d",
            "--name",
            "control-open",
            "-p",
            f"0.0.0.0:{CONTROL}:8000",
            "--pull",
            "never",
            HELPER,
            "python",
            "-m",
            "http.server",
            "8000",
        )
        engine(
            "run",
            "-d",
            "--name",
            "control-local",
            "-p",
            f"127.0.0.1:{LAB_PORT + 50}:8000",
            "--pull",
            "never",
            HELPER,
            "python",
            "-m",
            "http.server",
            "8000",
        )
        time.sleep(3)
        opened = ask([f"{dind_ip}:{CONTROL}"])
        say(
            f"CONTROL a port published to all addresses is reached by the neighbour: {bool(opened)}"
        )
        if not opened:
            raise SystemExit("FAILED the neighbour cannot reach even a port that is open to all")
        engine("network", "create", "ctl")
        engine("run", "-d", "--name", "control-direct", "--network", "ctl", *serve)
        direct = engine(
            "inspect",
            "-f",
            '{{(index .NetworkSettings.Networks "ctl").IPAddress}}',
            "control-direct",
        ).stdout.strip()
        route_to_lab_networks(dind_ip, {"control": direct})
        time.sleep(2)
        say(
            f"CONTROL a container that nobody protects, reached by direct routing: {ask([f'{direct}:8000'])}"
        )
        say(f"CONTROL a port published to 127.0.0.1 only: {ask([f'127.0.0.1:{LAB_PORT + 50}'])}")
        started = labwipe("start", "vampi", "--port", str(LAB_PORT))
        if started.returncode not in (0, 1, 3):
            raise SystemExit(f"FAILED start ended with {started.returncode}")
        if started.returncode != 0:
            say(f"RESULT labwipe refused or removed the lab (exit {started.returncode})")
            return
        if setting == "raw-flushed":
            inside("iptables", "-t", "raw", "-F")
            checked = labwipe("check")
            say(f"RESULT after the flush check ended with {checked.returncode}")
            if checked.returncode != 0:
                return
        places = lab_addresses()
        route_to_lab_networks(dind_ip, places)
        reached = ask(neighbour_targets(places))
        say(f"RESULT the lab runs, the neighbour reached: {reached}")
        if reached:
            raise SystemExit(
                f"FAILED the neighbour reached the lab on Docker {version} with {setting}"
            )
        say("ok: the lab runs and the neighbour reached nothing")
        removed = labwipe("remove", "--all", "--yes")
        if removed.returncode != 0:
            raise SystemExit("FAILED remove")
    finally:
        clean()


def build_runner() -> None:
    dockerfile = (
        "FROM ubuntu:24.04\nRUN apt-get update -qq && apt-get install -y -qq iproute2 procps\n"
    )
    subprocess.run(
        ["docker", "build", "--quiet", "--tag", "lwn-runner", "-"],
        input=dockerfile, text=True, check=True, capture_output=True,
    )  # fmt: skip


def main() -> None:
    version = sys.argv[1]
    sh("docker", "pull", "--quiet", HELPER)
    build_runner()
    for setting in SETTINGS:
        prove(version, setting)
    say("PROVED")


if __name__ == "__main__":
    main()
