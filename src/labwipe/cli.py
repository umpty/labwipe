import argparse
import errno
import os
import signal
import sys
from collections.abc import Sequence
from importlib.metadata import version

from labwipe import catalog, marks, output
from labwipe.context import Context
from labwipe.deploy import NotProven, start_lab
from labwipe.engine import Engine, EngineError, Refused, require_usable
from labwipe.images import ensure_image
from labwipe.proof import Proof, Subject, prove
from labwipe.remove import NOT_LOOKED_AT, Report, Selection, remove
from labwipe.running import Instance, instances
from labwipe.state import State

PROGRAM = "labwipe"
CLOSED_PIPE = errno.EINVAL if sys.platform == "win32" else errno.EPIPE
OK, FAILED, USAGE, UNPROVEN = 0, 1, 2, 3
SHOWN = 15
CHECKED = "not reachable from the network, no internet"
NOT_TRIED = (
    "UDP ports of the outside probes",
    "another computer on the network",
    "traffic that the engine itself sends",
)
EPILOG = (
    "exit codes: 0 done, 1 failed or refused, 2 wrong usage, "
    "3 isolation not proven (the lab was removed). example: %(prog)s start vampi"
)


class Stopped(BaseException):
    """A termination signal arrived."""

    def __init__(self, number: int) -> None:
        super().__init__(number)
        self.number = number


def on_signal(number: int, _frame: object) -> None:
    raise Stopped(number)


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog=PROGRAM, allow_abbrev=False, epilog=EPILOG)
    top.add_argument("--version", action="version", version=version(PROGRAM))
    sub = top.add_subparsers(dest="command", required=True, metavar="command")
    show = sub.add_parser("list", allow_abbrev=False, help="show the labs and the ones running")
    show.add_argument("--json", action="store_true", help="one JSON document")
    fetch = sub.add_parser("fetch", allow_abbrev=False, help="pull the images of labs by digest")
    fetch.add_argument("labs", nargs="*", metavar="lab")
    fetch.add_argument("--all", action="store_true", help="every lab that fits this computer")
    begin = sub.add_parser("start", allow_abbrev=False, help="start a lab and prove its isolation")
    begin.add_argument("lab")
    begin.add_argument("--port", type=int, help="first port on 127.0.0.1, 1024 to 65535")
    begin.add_argument(
        "--full", action="store_true", help="try all 65535 ports, not the common ones"
    )
    begin.add_argument("--json", action="store_true", help="one JSON document")
    again = sub.add_parser(
        "check", allow_abbrev=False, help="prove the isolation of running labs again"
    )
    again.add_argument("id", nargs="?", help="a lab id, default every lab")
    again.add_argument("--full", action="store_true", help="try all 65535 ports")
    again.add_argument("--json", action="store_true", help="one JSON document")
    reset = sub.add_parser("reset", allow_abbrev=False, help="remove a lab and start it new")
    reset.add_argument("id")
    gone = sub.add_parser("remove", allow_abbrev=False, help="remove labs and what they pulled")
    gone.add_argument("what", nargs="?", metavar="id|lab", help="a lab id or a lab name")
    gone.add_argument(
        "--all", action="store_true", help="every lab, and every image labwipe pulled"
    )
    gone.add_argument("--dry-run", action="store_true", help="show what would be removed")
    gone.add_argument("--yes", action="store_true", help="do not ask")
    return top


def make_context(*, strict: bool) -> Context:
    engine = Engine()
    if strict:
        facts = require_usable(engine)
    else:
        if not engine.endpoint_is_local():
            raise Refused("the Docker engine must be on this computer (a unix socket or a pipe)")
        facts = engine.facts()
    return Context(engine, facts, State(facts.engine_id))


def plural(count: int, word: str) -> str:
    many = "tries" if word == "try" else f"{word}s"
    return f"{count:,} {word if count == 1 else many}"


def proof_lines(proof: Proof) -> list[str]:
    rows = [f"reached: {item}" for item in proof.findings]
    rows += [f"not proven: {item}" for item in proof.unproven]
    shown = rows[:SHOWN]
    return shown + ([f"and {len(rows) - SHOWN} more"] if len(rows) > SHOWN else [])


def started_document(one: Instance, proof: Proof) -> dict[str, object]:
    return {
        "id": one.instance,
        "lab": one.lab,
        "urls": one.urls(),
        "checked": {"tried": proof.tried, "result": CHECKED, "notes": proof.notes},
        "not_tried": list(NOT_TRIED),
    }


def run_list(args: argparse.Namespace) -> int:
    running: list[Instance] = []
    try:
        running = instances(make_context(strict=False))
    except (EngineError, Refused) as error:
        output.note(f"{PROGRAM}: running labs not shown: {error}")
    if args.json:
        output.document(
            {
                "labs": [
                    {
                        "name": lab.name,
                        "kind": lab.kind,
                        "size_mb": lab.size_mb,
                        "arches": list(lab.arches),
                    }
                    for lab in catalog.LABS
                ],
                "running": [
                    {"id": one.instance, "lab": one.lab, "urls": one.urls(), "running": one.running}
                    for one in running
                ],
            }
        )
        return OK
    for lab in catalog.LABS:
        size = f"{lab.size_mb} MB"
        output.line(f"{lab.name:<12} {lab.kind:<12} {size:>7}   {' '.join(lab.arches)}")
    for one in running:
        state = "" if one.running else "  stopped"
        output.line(f"{one.instance}  {one.lab}  {' '.join(one.urls())}{state}")
    return OK


def run_fetch(args: argparse.Namespace) -> int:
    if bool(args.labs) == args.all:
        output.note(f"{PROGRAM}: fetch needs lab names or --all")
        return USAGE
    ctx = make_context(strict=True)
    wanted = []
    for name in args.labs or [lab.name for lab in catalog.LABS]:
        lab = catalog.find(name)
        if lab is None:
            raise Refused(f"there is no lab named {name}: see {PROGRAM} list")
        if ctx.facts.arch not in lab.arches:
            if args.all:
                output.note(f"skipping {lab.name}: only for {' '.join(lab.arches)}")
                continue
            only = " ".join(lab.arches)
            raise Refused(f"{lab.name} is only built for {only}, this engine is {ctx.facts.arch}")
        catalog.validate(lab)
        wanted.append(lab)
    with ctx.state.locked():
        pulled = 0
        for ref in dict.fromkeys(
            [catalog.HELPER, *(s.image for lab in wanted for s in lab.services)]
        ):
            pulled += ensure_image(ctx, ref, "fetch")
    output.line(f"fetched {plural(len(wanted), 'lab')}, {pulled} pulled now, the rest was there")
    return OK


def run_start(args: argparse.Namespace) -> int:
    lab = catalog.find(args.lab)
    if lab is None:
        raise Refused(f"there is no lab named {args.lab}: see {PROGRAM} list")
    if args.port is not None and not 1024 <= args.port <= 65000:  # noqa: PLR2004
        output.note(f"{PROGRAM}: --port must be between 1024 and 65000")
        return USAGE
    ctx = make_context(strict=True)
    with ctx.state.locked():
        started = start_lab(ctx, lab, args.port, full=args.full)
    one = Instance(started.instance, started.lab, started.forwards, True)
    if args.json:
        output.document(started_document(one, started.proof))
    else:
        output.line(f"{one.urls()[0]}   checked: {CHECKED}")
        for url in one.urls()[1:]:
            output.line(url)
        output.line(f"id {one.instance}   {plural(started.proof.tried, 'try')}, none got through")
    return OK


def run_check(args: argparse.Namespace) -> int:
    if args.id is not None and not marks.is_id(args.id):
        output.note(f"{PROGRAM}: {args.id} is not a lab id")
        return USAGE
    ctx = make_context(strict=True)
    code = OK
    with ctx.state.locked():
        found = [one for one in instances(ctx) if args.id in (None, one.instance)]
        if not found:
            raise Refused("no lab is running" if args.id is None else f"no lab with id {args.id}")
        for one in found:
            proof = prove(
                ctx.engine,
                Subject(one.instance, one.lab, one.forwards, args.full),
                catalog.HELPER,
                ctx.read_host,
            )
            if proof.ok:
                if args.json:
                    output.document(started_document(one, proof))
                else:
                    tries = plural(proof.tried, "try")
                    output.line(f"{one.instance}  {one.lab}  checked: {CHECKED}  ({tries})")
                continue
            code = UNPROVEN
            output.lines(f"{one.instance}  {row}" for row in proof_lines(proof))
            report = remove(ctx, Selection(instance=one.instance), keep_fetched=True)
            output.line(
                f"{one.instance}  removed, because the isolation is not proven: {summary(report)}"
            )
    return code


def summary(report: Report) -> str:
    counts = report.counts
    parts = [
        plural(counts["container"], "container"),
        plural(counts["network"], "network"),
        plural(counts["volume"], "volume"),
        plural(counts["image"], "image"),
    ]
    text = ", ".join(parts)
    if counts["image"]:
        text += f" ({output.size(report.freed)})"
    return text


def run_reset(args: argparse.Namespace) -> int:
    if not marks.is_id(args.id):
        output.note(f"{PROGRAM}: {args.id} is not a lab id")
        return USAGE
    ctx = make_context(strict=True)
    with ctx.state.locked():
        found = [one for one in instances(ctx) if one.instance == args.id]
        if not found:
            raise Refused(f"no lab with id {args.id}")
        one = found[0]
        lab = catalog.find(one.lab)
        if lab is None:
            raise Refused(f"{one.lab} is not a lab of this version")
        report = remove(ctx, Selection(instance=one.instance), keep_fetched=True)
        if not report.clean:
            raise EngineError(
                "the old lab could not be removed completely: " + "; ".join(report.left)
            )
        started = start_lab(ctx, lab, one.forwards[0].host_port)
    output.line(f"http://127.0.0.1:{started.forwards[0].host_port}   checked: {CHECKED}")
    output.line(f"id {started.instance}   was {one.instance}")
    return OK


def run_remove(args: argparse.Namespace) -> int:
    if args.all == (args.what is not None):
        output.note(f"{PROGRAM}: remove needs an id, a lab name or --all")
        return USAGE
    selection = Selection()
    if args.what is not None:
        if marks.is_id(args.what):
            selection = Selection(instance=args.what)
        elif catalog.find(args.what) is not None:
            selection = Selection(lab=args.what)
        else:
            output.note(f"{PROGRAM}: {args.what} is not a lab id or a lab name")
            return USAGE
    ctx = make_context(strict=False)
    with ctx.state.locked():
        plan = remove(ctx, selection, keep_fetched=not selection.everything, dry_run=True)
        if args.dry_run:
            output.line(f"would remove {summary(plan)}")
            return OK
        if not args.yes:
            if not sys.stdin.isatty():
                output.note(f"{PROGRAM}: remove asks first; give --yes when there is no terminal")
                return USAGE
            sys.stderr.write(f"remove {summary(plan)}? [y/N] ")
            if sys.stdin.readline().strip().lower() != "y":
                output.note("nothing removed")
                return FAILED
        report = remove(ctx, selection, keep_fetched=not selection.everything)
    return describe(report)


def describe(report: Report) -> int:
    ended = "Nothing left." if report.clean else "Left: " + "; ".join(report.left or ["see above"])
    output.line(f"removed {summary(report)}. {ended}")
    output.lines(report.kept)
    if report.gone:
        output.note(f"{len(report.gone)} things from before the first lab are gone, not by labwipe")
    output.lines(f"ALARM {row}" for row in report.alarms)
    if report.clean:
        output.note("not looked at: " + ", ".join(NOT_LOOKED_AT))
    return OK if report.clean else FAILED


def dispatch(args: argparse.Namespace) -> int:
    handlers = {
        "list": run_list,
        "fetch": run_fetch,
        "start": run_start,
        "check": run_check,
        "reset": run_reset,
        "remove": run_remove,
    }
    return handlers[args.command](args)


def main(argv: Sequence[str] | None = None) -> int:
    if sys.stdout is None:
        sys.exit(f"{PROGRAM}: there is no standard output")
    args = parser().parse_args(argv)
    signal.signal(signal.SIGTERM, on_signal)
    try:
        try:
            code = dispatch(args)
        except NotProven as error:
            output.note(f"{PROGRAM}: isolation not proven, the lab was removed")
            for row in proof_lines(error.proof):
                output.note(row)
            code = UNPROVEN
        except (EngineError, Refused) as error:
            output.note(f"{PROGRAM}: {error!s}")
            code = FAILED
        except KeyboardInterrupt:
            code = 130
        except Stopped as stopped:
            code = 128 + stopped.number
        finally:
            sys.stdout.flush()
    except OSError as error:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        if error.errno != CLOSED_PIPE:
            sys.stderr.write(f"{PROGRAM}: {error.strerror}\n")
            return FAILED
        return OK
    return code
