import json
import sys
import unicodedata
from collections.abc import Iterable

ASCII_END = 256
ESCAPED = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
MEGABYTE = 1_000_000
GIGABYTE = 1_000_000_000


def safe(text: str) -> str:
    """Control and invisible characters and line breaks written out, so output cannot be forged."""
    parts = []
    for char in text:
        if char == "\\":
            parts.append("\\\\")
        elif unicodedata.category(char) in ESCAPED:
            code = ord(char)
            parts.append(f"\\x{code:02x}" if code < ASCII_END else f"\\u{code:04x}")
        else:
            parts.append(char)
    return "".join(parts)


def line(text: str = "") -> None:
    sys.stdout.write(f"{safe(text)}\n")


def lines(items: Iterable[str]) -> None:
    for item in items:
        line(item)


def note(text: str) -> None:
    sys.stderr.write(f"{safe(text)}\n")


def document(value: object) -> None:
    sys.stdout.write(f"{json.dumps(value, sort_keys=True, ensure_ascii=True)}\n")


def size(nbytes: int) -> str:
    if nbytes >= GIGABYTE:
        return f"{nbytes / GIGABYTE:.1f} GB"
    return f"{round(nbytes / MEGABYTE)} MB"
