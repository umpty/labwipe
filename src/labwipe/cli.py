import argparse
import errno
import os
import signal
import sys
from collections.abc import Sequence
from importlib.metadata import version
from typing import NoReturn

from labwipe import output

PROGRAM = "labwipe"
CLOSED_PIPE = errno.EINVAL if sys.platform == "win32" else errno.EPIPE
OK, FAILED, UNPROVEN = 0, 1, 3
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


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        super().error(output.safe(message))


def parser() -> argparse.ArgumentParser:
    top = Parser(prog=PROGRAM, allow_abbrev=False, epilog=EPILOG)
    top.add_argument("--version", action="version", version=version(PROGRAM))
    sub = top.add_subparsers(dest="command", required=True, metavar="command")
    show = sub.add_parser("list", allow_abbrev=False, help="show the labs and the ones running")
    show.add_argument("--json", action="store_true", help="one JSON document")
    fetch = sub.add_parser("fetch", allow_abbrev=False, help="pull the images of labs by digest")
    fetch.add_argument("labs", nargs="*", metavar="lab")
    fetch.add_argument("--all", action="store_true", help="every lab that fits this computer")
    begin = sub.add_parser("start", allow_abbrev=False, help="start a lab and prove its isolation")
    begin.add_argument("lab", nargs="?")
    begin.add_argument(
        "--from", dest="folder", metavar="folder", help="a folder with a compose file"
    )
    begin.add_argument(
        "--pin-tags", action="store_true", help="with --from: take the digest a tag has now"
    )
    begin.add_argument("--port", type=int, help="first port on 127.0.0.1, 1024 to 65000")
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
    gone.add_argument("--json", action="store_true", help="one JSON document")
    return top


def usage_error(message: str) -> NoReturn:
    parser().error(message)


def main(argv: Sequence[str] | None = None) -> int:
    if sys.stdout is None:
        sys.exit(f"{PROGRAM}: there is no standard output")
    args = parser().parse_args(argv)
    from labwipe import commands  # noqa: PLC0415
    from labwipe.deploy import NotProven  # noqa: PLC0415
    from labwipe.engine import EngineError, Problems, Refused  # noqa: PLC0415

    signal.signal(signal.SIGTERM, on_signal)
    try:
        try:
            code = commands.dispatch(args)
        except NotProven as error:
            output.note(f"{PROGRAM}: isolation not proven, the lab was removed")
            if getattr(args, "json", False):
                output.document(commands.failure_document(error.proof))
            for row in commands.proof_lines(error.proof):
                output.note(row)
            code = UNPROVEN
        except Problems as error:
            many = len(error.rows) > 1
            output.note(
                f"{PROGRAM}: {len(error.rows)} problems, each to repair:"
                if many
                else f"{PROGRAM}: a problem to repair:"
            )
            for row in error.rows:
                output.note(f"  {row}")
            code = FAILED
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
