"""Proof against a real Docker engine (28 or newer). Run it with `make prove`, on a worker.

Every step compares the engine before and after with plain docker commands, not with labwipe.
"""

import http.server
import json
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from labwipe import catalog, deploy, marks
from labwipe.context import Context
from labwipe.deploy import NotProven, start_lab
from labwipe.engine import Engine, EngineError, require_usable
from labwipe.hosts import read_host
from labwipe.images import ensure_image
from labwipe.proof import GATEWAY_OPTION
from labwipe.remove import Selection, remove
from labwipe.state import State

HERE = Path(__file__).parent
ALL_ADDRESSES = "0.0.0.0"  # noqa: S104
CLI = str(Path(sys.executable).with_name("labwipe"))
START_BUDGET_MS = 200
KILL_AFTER = (0.3, 0.8, 1.5, 2.5, 4.0, 6.0, 9.0)
PROBE = (
    "import socket,sys\n"
    "s=socket.socket(); s.settimeout(3)\n"
    "try:\n s.connect((sys.argv[1], int(sys.argv[2]))); print('open')\n"
    "except OSError as e:\n print('closed')\n"
)


def say(text: str) -> None:
    sys.stdout.write(f"{text}\n")
    sys.stdout.flush()


def sh(*args: str, check: bool = True) -> str:
    done = subprocess.run(args, capture_output=True, text=True, check=False, timeout=900)
    if check and done.returncode != 0:
        raise SystemExit(f"FAILED {' '.join(args)}\n{done.stdout}\n{done.stderr}")
    return done.stdout


def world() -> dict[str, list[str]]:
    def lines(*args: str) -> list[str]:
        return sorted(row for row in sh("docker", *args).splitlines() if row)

    return {
        "containers": lines("ps", "-a", "-q", "--no-trunc"),
        "networks": lines("network", "ls", "-q", "--no-trunc"),
        "volumes": lines("volume", "ls", "-q"),
        "images": lines("image", "ls", "-a", "-q", "--no-trunc"),
    }


def same(before: dict[str, list[str]], why: str) -> None:
    after = world()
    if before != after:
        for kind, names in before.items():
            say(
                f"  {kind}: extra {sorted(set(after[kind]) - set(names))} "
                f"missing {sorted(set(names) - set(after[kind]))}"
            )
        raise SystemExit(f"FAILED the engine is not as before: {why}")
    say(f"ok: the engine is as before: {why}")


def cli(*args: str) -> subprocess.CompletedProcess[str]:
    done = subprocess.run([CLI, *args], capture_output=True, text=True, check=False, timeout=1500)
    say(f"$ labwipe {' '.join(args)}  ->  {done.returncode}\n{done.stdout}{done.stderr}".rstrip())
    return done


def expect(done: subprocess.CompletedProcess[str], code: int, why: str) -> None:
    if done.returncode != code:
        raise SystemExit(f"FAILED {why}: exit {done.returncode}, wanted {code}")
    say(f"ok: {why}")


def build_image(name: str, script: str) -> str:
    with tempfile.TemporaryDirectory(prefix="labwipe-prove-") as folder:
        (Path(folder) / "app.py").write_text((HERE / script).read_text())
        (Path(folder) / "Dockerfile").write_text(
            f"FROM {catalog.HELPER}\nCOPY app.py /app.py\nUSER 65534\n"
            'CMD ["python", "-I", "/app.py"]\n'
        )
        sh("docker", "build", "--quiet", "--tag", name, folder)
    return sh("docker", "image", "inspect", "--format", "{{.Id}}", name).strip()


def make_lab(name: str, image: str, env: dict[str, str] | None = None) -> catalog.Lab:
    service = catalog.Service("app", image, 128, 0.5, env=tuple((env or {}).items()), pids=64)
    return catalog.Lab(name, "test", (service,), (catalog.Publish("app", 8000),), 18900)


def context() -> Context:
    engine = Engine()
    facts = require_usable(engine)
    return Context(engine, facts, State(facts.engine_id), say=say)


def answer_of(port: int) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as reply:
        return str(reply.read().decode())


def http_status(port: int) -> int:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as reply:
            return int(reply.status)
    except urllib.error.HTTPError as error:
        return int(error.code)


def independent_probe(image: str, address: str, port: int) -> str:
    """A container of its own, on the default network, tries one address."""
    return sh(
        "docker", "run", "--rm", "--pull", "never", "--cpus", "0.5", "--memory", "64m",
        "--pids-limit", "32", "--cap-drop", "ALL", "--read-only", image, "python", "-I", "-c",
        PROBE, address, str(port),
    ).strip()  # fmt: skip


def experiment_isolated_publish(image: str) -> None:
    """Does a published port work on an internal isolated network? The idea file did not know."""
    sh(
        "docker",
        "network",
        "create",
        "--internal",
        "-o",
        f"{GATEWAY_OPTION}=isolated",
        "lwprove-iso",
    )
    try:
        sh(
            "docker",
            "run",
            "-d",
            "--name",
            "lwprove-iso",
            "--network",
            "lwprove-iso",
            "-p",
            "127.0.0.1:18990:8000",
            image,
        )
        time.sleep(3)
        try:
            works = answer_of(18990) == "ok"
        except OSError:
            works = False
        verdict = "works" if works else "does not work"
        say(f"EXPERIMENT publishing a port from an internal isolated network {verdict}")
    finally:
        sh("docker", "rm", "-f", "lwprove-iso", check=False)
        sh("docker", "network", "rm", "lwprove-iso", check=False)


def prove_real_labs(image: str) -> None:
    arch = context().facts.arch
    ran = []
    for lab in catalog.LABS:
        if arch not in lab.arches:
            continue
        ran.append(lab.name)
        before = world()
        began = time.perf_counter()
        started = cli("start", lab.name, "--full")
        seconds = time.perf_counter() - began
        say(f"BUDGET start {lab.name}, with the pull and every port: {seconds:.0f} s")
        expect(started, 0, f"{lab.name} starts and the isolation is proven on every port")
        url = started.stdout.split()[0]
        port = int(url.rsplit(":", 1)[1])
        status = http_status(port)
        require(100 <= status < 600, f"{lab.name} answers with HTTP {status} on {url}")
        view = read_host()
        ref = lab.services[0].image
        say(
            sh(
                "docker",
                "image",
                "inspect",
                "--format",
                "TAGS {{json .RepoTags}} DIGESTS {{json .RepoDigests}}",
                ref,
            ).strip()
        )
        for address in (*view.addresses, *view.routers):
            result = independent_probe(image, address, port)
            if result not in {"open", "closed"}:
                raise SystemExit("FAILED the independent probe gave no answer")
            if result == "open":
                raise SystemExit(f"FAILED {lab.name}: another container reaches {address}:{port}")
        count = len(view.addresses)
        say(f"ok: {lab.name} cannot be reached by another container on {count} addresses")
        expect(cli("check", "--full"), 0, f"{lab.name} is proven again")
        began = time.perf_counter()
        done = cli("remove", "--all", "--yes")
        say(f"BUDGET remove {lab.name}: {time.perf_counter() - began:.1f} s")
        expect(done, 0, f"{lab.name} is removed")
        if "Nothing left." not in done.stdout:
            raise SystemExit("FAILED remove did not say that nothing is left")
        same(before, f"after {lab.name}")
    every = [lab.name for lab in catalog.LABS if arch in lab.arches]
    require(ran == every, f"every lab of the catalog for {arch} was started: {' '.join(ran)}")
    if arch == "amd64":
        require(len(ran) == len(catalog.LABS), "all five labs of the catalog ran")


def prove_escape(ok_image: str, escape_image: str) -> None:
    ctx = context()
    before = world()
    view = read_host()
    targets = [["1.1.1.1", 443], ["9.9.9.9", 53]]
    for address in (*view.addresses, *view.routers):
        targets += [[address, port] for port in (22, 53, 80, 443, 2375, 8080)]
    gateway = sh(
        "docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"
    ).strip()
    targets += [[gateway, port] for port in (22, 80, 443, 2375, 8080)]
    lab = make_lab("escape", escape_image, {"ESCAPE_TARGETS": json.dumps(targets)})
    started = start_lab(ctx, lab, 18900, full=True)
    port = started.forwards[0].host_port
    deadline = time.monotonic() + 40
    seen = json.loads(answer_of(port))
    while seen["rounds"] < 3 and time.monotonic() < deadline:
        time.sleep(1)
        seen = json.loads(answer_of(port))
    if seen["rounds"] < 3 or seen["reached"]:
        raise SystemExit(f"FAILED an application that tries to get out: {seen}")
    rounds = seen["rounds"]
    say(f"ok: an application that tried {rounds} rounds on {len(targets)} targets reached nothing")
    report = remove(ctx, Selection(), keep_fetched=False)
    if not report.clean:
        raise SystemExit(f"FAILED left: {report.left}")
    same(before, "after the escaping application")
    start_lab(ctx, make_lab("okapp", ok_image), 18901).instance  # noqa: B018
    remove(ctx, Selection(), keep_fetched=False)
    same(before, "after the ordinary application")


def prove_negative_controls(image: str) -> None:
    """The proof has to notice a lab that leaks: each safety is taken away on purpose."""
    ctx = context()
    before = world()
    lab = make_lab("okapp", image)

    def leaky_networks(inner_ctx: Context, instance: str, name: str) -> tuple[str, str]:
        inner, front = f"labwipe-{instance}-lab", f"labwipe-{instance}-front"
        inner_ctx.engine.call(
            "network",
            "create",
            *marks.label_args(marks.labels(instance, name, "lab-network")),
            inner,
        )
        inner_ctx.engine.call(
            "network",
            "create",
            *marks.label_args(marks.labels(instance, name, "front-network")),
            front,
        )
        return inner, front

    def open_publish(host_port: int, listen_port: int) -> list[str]:
        return ["--publish", f"{ALL_ADDRESSES}:{host_port}:{listen_port}/tcp"]

    with mock.patch.object(deploy, "make_networks", leaky_networks):
        caught = expect_not_proven(ctx, lab)
    require(
        any("the lab reaches" in row or "answers a DNS" in row for row in caught),
        "a lab network with a way out is seen by the probe from inside",
    )
    require(
        any("not internal and isolated" in row for row in caught),
        "and by the check of the configuration",
    )
    with mock.patch.object(deploy, "publish_args", open_publish):
        caught = expect_not_proven(ctx, lab)
    require(
        any("another container reaches port" in row for row in caught),
        "a port open to all addresses is seen by another container",
    )
    require(
        any("this computer reaches port" in row for row in caught),
        "and by this computer on its own address",
    )
    same(before, "after the labs that leaked")


def expect_not_proven(ctx: Context, lab: catalog.Lab) -> list[str]:
    try:
        start_lab(ctx, lab, 18902)
    except NotProven as error:
        for row in (*error.proof.findings, *error.proof.unproven):
            say(f"  {row}")
        return error.proof.findings
    raise SystemExit("FAILED a lab that leaks was left running")


def require(condition: bool, why: str) -> None:
    if not condition:
        raise SystemExit(f"FAILED {why}")
    say(f"ok: {why}")


def prove_tampering(image: str) -> None:
    ctx = context()
    before = world()
    start_lab(ctx, make_lab("okapp", image), 18903)
    container = sh(
        "docker", "ps", "-q", "--no-trunc", "--filter", f"label={marks.ROLE}=lab"
    ).split()[0]
    sh("docker", "network", "connect", "bridge", container)
    expect(cli("check"), 3, "a lab that was given a second network is stopped by check")
    same(before, "after check removed the tampered lab")


def prove_reset() -> None:
    before = world()
    started = cli("start", "vampi", "--port", "18950")
    expect(started, 0, "vampi starts for the reset")
    old = started.stdout.splitlines()[1].split()[1]
    reset = cli("reset", old)
    expect(reset, 0, "reset gives a new lab")
    rows = reset.stdout.splitlines()
    require(rows[0].startswith("http://127.0.0.1:18950"), "on the same port")
    require(rows[1].split()[1] != old, "with another id")
    expect(cli("check", "--full"), 0, "that is proven on every port")
    expect(cli("remove", "--all", "--yes"), 0, "and removed")
    same(before, "after reset")


def prove_budgets() -> None:
    times = []
    for _ in range(50):
        began = time.perf_counter()
        subprocess.run([CLI, "--version"], capture_output=True, check=True)
        times.append((time.perf_counter() - began) * 1000)
    times.sort()
    say(f"BUDGET --version: median {times[25]:.0f} ms, p99 {times[49]:.0f} ms of 50 runs")
    require(times[25] < START_BUDGET_MS, f"the median start is under {START_BUDGET_MS} ms")


class RequestCounter:
    """A server on this computer that counts what asks it for anything."""

    def __init__(self) -> None:
        counter = self
        self.count = 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                counter.count += 1
                self.send_response(404)
                self.end_headers()

            def log_message(self, *_args: object) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/y.git"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def prove_compose(image: str) -> None:
    """A folder with a compose file becomes a lab, and a dangerous one is refused untouched."""
    before = world()
    with tempfile.TemporaryDirectory(prefix="labwipe-prove-") as folder:
        file = Path(folder) / "docker-compose.yml"
        base = f"services:\n  app:\n    image: {image}\n    ports: ['8000']\n"
        file.write_text(base + "    environment:\n      A: x\n")
        started = cli("start", "--from", folder, "--full")
        expect(started, 0, "a lab from a compose file starts and is proven")
        expect(cli("check", "--full"), 0, "and is proven again")
        done = cli("remove", "--all", "--yes")
        expect(done, 0, "and is removed")
        same(before, "after the lab from a compose file")
        file.write_text(
            "services:\n  app:\n    image: python:3.13-alpine\n"
            "    command: python -m http.server 8000\n    ports: ['8000']\n"
        )
        refused = cli("start", "--from", folder)
        expect(refused, 1, "an image with a tag only is refused")
        require("--pin-tags" in refused.stderr, "and the message names the way out")
        expect(cli("start", "--from", folder, "--pin-tags"), 0, "--pin-tags takes its digest")
        expect(cli("remove", "--all", "--yes"), 0, "and the lab is removed")
        same(before, "after the lab with a pinned tag")
        readme = (HERE.parents[1] / "README.md").read_text()
        example = re.search(r"```yaml\n(.*?)```", readme, re.DOTALL)
        require(example is not None, "the README has a compose example")
        file.write_text(example.group(1) if example else "")
        started = cli("start", "--from", folder, "--pin-tags")
        expect(started, 0, "the example of the README starts, literally")
        expect(cli("remove", "--all", "--yes"), 0, "and is removed")
        same(before, "after the example of the README")
        counter = RequestCounter()
        for spelled, name in (
            (
                f"!!merge services:\n  name:\n    extends: {{file: {counter.url}, service: v}}\n",
                "plain word",
            ),
            (f'"inc\\u006cude": {counter.url}\nservices: {{}}\n', "include"),
        ):
            file.write_text(spelled)
            refused = cli("start", "--from", folder)
            expect(refused, 1, f"{name} behind a tag or an escape is refused")
            require(name in refused.stderr, f"and the message says {name}")
        require(counter.count == 0, "and docker asked no server about it")
        counter.stop()
        file.write_text(
            "services:\n  a:\n    build: .\n    privileged: true\n    environment: {X: $Y}\n"
        )
        many = cli("start", "--from", folder)
        expect(many, 1, "a file with several problems is refused")
        require(many.stderr.count("\n  a: ") >= 3, "and every problem is told on a line of its own")
        file.write_text(base)
        for spelled, name in (
            ('"inc\\u006cude": [../outside.yml]\nservices: {}\n', "include"),
            ("? include\n: [../outside.yml]\nservices: {}\n", "include"),
            (base + '    "\\x65xtends": {file: ../outside.yml, service: b}\n', "extends"),
        ):
            file.write_text(spelled)
            refused = cli("start", "--from", folder)
            expect(refused, 1, f"{name} spelled in a way that only the parser reads is refused")
            require(name in refused.stderr, f"and the message names {name}")
        file.write_text(base)
        for extra, reason in (
            ("    privileged: true\n", "privileged"),
            ("    network_mode: host\n", "network_mode"),
            ("    cap_add: [SYS_ADMIN]\n", "cap_add"),
            ("    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", "bind"),
            ("    volumes:\n      - /:/host\n", "bind"),
            ("    pid: host\n", "pid"),
        ):
            file.write_text(base + extra)
            refused = cli("start", "--from", folder)
            expect(refused, 1, f"a compose file with {reason} is refused")
            require(reason in refused.stderr, f"and the message names {reason}")
            same(before, f"after the refused {reason}")


def prove_strangers(image: str) -> None:
    """A user's commit, container and tag are not ours, whatever labels they carry."""
    before = world()
    start_lab(context(), make_lab("okapp", image), 18905)
    container = sh(
        "docker", "ps", "-q", "--no-trunc", "--filter", f"label={marks.ROLE}=lab"
    ).split()[0]
    sh("docker", "commit", container, "labwipe-prove-notes:latest")
    sh(
        "docker",
        "run",
        "-d",
        "--name",
        "labwipe-prove-work",
        "-v",
        "/data",
        "labwipe-prove-notes:latest",
        "sleep",
        "600",
    )
    sh(
        "docker",
        "exec",
        "--user",
        "root",
        "labwipe-prove-work",
        "sh",
        "-c",
        "echo mine > /data/file",
    )
    try:
        done = cli("remove", "--all", "--yes")
        expect(done, 0, "remove with a container of the user made from a committed lab")
        mine = sh("docker", "exec", "labwipe-prove-work", "cat", "/data/file").strip()
        require(mine == "mine", "the container of the user and its volume are untouched")
        tags = sh("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}")
        require("labwipe-prove-notes:latest" in tags, "and so is the committed image")
    finally:
        sh("docker", "rm", "-f", "-v", "labwipe-prove-work", check=False)
        sh("docker", "rmi", "labwipe-prove-notes:latest", check=False)
    same(before, "after the commit of the user")
    expect(cli("fetch", "vampi"), 0, "fetch vampi")
    sh("docker", "pull", "--quiet", "erev0s/vampi:latest")
    try:
        done = cli("remove", "--all", "--yes")
        expect(done, 0, "remove after the user pulled a tag of the same image")
        require("has a tag of yours" in done.stdout, "and it says that the tag stays")
        tags = sh("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}")
        require("erev0s/vampi:latest" in tags, "the tag of the user is still there")
    finally:
        sh("docker", "rmi", "erev0s/vampi:latest", check=False)
    expect(cli("remove", "--all", "--yes"), 0, "and a second remove ends clean")


def prove_kills(image: str) -> None:
    before = world()
    for delay in KILL_AFTER:
        child = subprocess.Popen([sys.executable, "-I", __file__, "_start", image])
        time.sleep(delay)
        child.send_signal(signal.SIGKILL)
        child.wait()
        done = cli("remove", "--all", "--yes")
        waited = 0
        while done.returncode != 0 and "is still running" in done.stdout and waited < 180:
            time.sleep(10)
            waited += 10
            done = cli("remove", "--all", "--yes")
        say(f"a pull that was still running after the kill: waited {waited} s")
        expect(done, 0, f"remove finishes what a process killed after {delay} s left")
        same(before, f"after a kill at {delay} s")


def prove_digests(image: str) -> None:
    ctx = context()
    before = world()
    try:
        ensure_image(ctx, "python@sha256:" + "0" * 64, "start")
    except EngineError as error:
        say(f"ok: an image with a digest that does not exist is refused: {error}")
    else:
        raise SystemExit("FAILED an image that does not exist was accepted")
    require(ctx.state.pulled() == [], "nothing was recorded for it")
    same(before, "after the refused pull")
    del image


def make_foreign(image: str) -> list[Callable[[], bool]]:
    """Objects of somebody else, named and labelled like labwipe's, that must survive."""
    sh("docker", "create", "--name", "labwipe-deadbeef-app", image)
    sh("docker", "create", "--name", "labwipe-cafe0001-proxy", "--label", f"{marks.MARK}=1", image)
    sh("docker", "volume", "create", "labwipe-deadbeef-v0")
    sh("docker", "network", "create", "labwipe-deadbeef-lab")
    return [
        lambda: "labwipe-deadbeef-app" in sh("docker", "ps", "-a", "--format", "{{.Names}}"),
        lambda: "labwipe-cafe0001-proxy" in sh("docker", "ps", "-a", "--format", "{{.Names}}"),
        lambda: "labwipe-deadbeef-v0" in sh("docker", "volume", "ls", "-q"),
        lambda: "labwipe-deadbeef-lab" in sh("docker", "network", "ls", "--format", "{{.Name}}"),
    ]


def start_child(image: str) -> None:
    ctx = context()
    start_lab(ctx, make_lab("okapp", image), 18904)


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "_start":
        start_child(sys.argv[2])
        return
    say(sh("docker", "version", "--format", "server {{.Server.Version}}").strip())

    ok_image = build_image("labwipe-prove-ok", "ok_app.py")
    escape_image = build_image("labwipe-prove-escape", "escape_app.py")
    alive = make_foreign(ok_image)
    try:
        experiment_isolated_publish(ok_image)
        before = world()
        prove_budgets()
        prove_real_labs(ok_image)
        prove_reset()
        prove_escape(ok_image, escape_image)
        prove_negative_controls(ok_image)
        prove_compose(ok_image)
        prove_tampering(ok_image)
        prove_strangers(ok_image)
        prove_kills(ok_image)
        prove_digests(ok_image)
        same(before, "after everything")
        require(
            all(check() for check in alive),
            "what was not made by labwipe is still there, with the names and labels of labwipe",
        )
    finally:
        sh("docker", "rm", "-f", "labwipe-deadbeef-app", "labwipe-cafe0001-proxy", check=False)
        sh("docker", "volume", "rm", "labwipe-deadbeef-v0", check=False)
        sh("docker", "network", "rm", "labwipe-deadbeef-lab", check=False)
    say("PROVED")


if __name__ == "__main__":
    main()
