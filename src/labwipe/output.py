import json
import sys
from collections.abc import Iterable


def safe(text: str) -> str:
    """Control characters and line breaks written out, so output cannot be forged."""
    parts = []
    for char in text:
        code = ord(char)
        if char == "\\":
            parts.append("\\\\")
        elif code < 32 or 127 <= code < 160 or code in (0x2028, 0x2029, 0x202E, 0x200B, 0xFEFF):
            parts.append(f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")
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
    megabytes = nbytes / 1_000_000
    return f"{megabytes / 1000:.1f} GB" if megabytes >= 1000 else f"{round(megabytes)} MB"
