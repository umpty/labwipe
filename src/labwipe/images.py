import json
import re

from labwipe.context import Context
from labwipe.engine import EngineError, Refused
from labwipe.jsonview import mapping, sequence, text
from labwipe.state import Pulled

PULL_WAIT = 1800.0
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def inspect_image(ctx: Context, ref: str) -> dict[str, object] | None:
    result = ctx.engine.call("image", "inspect", ref, check=False)
    if result.code != 0:
        return None
    try:
        found = json.loads(result.out)
    except ValueError:
        return None
    first = found[0] if isinstance(found, list) and found else None
    return first if isinstance(first, dict) else None


def wanted_digest(ref: str) -> str:
    match = DIGEST.search(ref)
    return match.group(0) if match else ""


def check_present(ctx: Context, ref: str, image: dict[str, object]) -> None:
    arch = text(image, "Architecture")
    if arch != ctx.facts.arch:
        raise Refused(f"the image {ref} here is for {arch or '?'}, not for {ctx.facts.arch}")
    digest = wanted_digest(ref)
    if ref.startswith("sha256:"):
        if text(image, "Id") != ref:
            raise Refused(f"the image {ref} is not the image with that id")
        return
    known = [str(item) for item in sequence(image, "RepoDigests")]
    if not any(item.endswith(f"@{digest}") for item in known):
        raise Refused(f"the image {ref} here does not have that digest")


def pull(ctx: Context, ref: str) -> dict[str, object]:
    ctx.engine.call(
        "pull", "--quiet", "--platform", f"linux/{ctx.facts.arch}", ref, timeout=PULL_WAIT
    )
    found = inspect_image(ctx, ref)
    if found is None:
        raise EngineError(f"the image {ref} is not there after the pull")
    check_present(ctx, ref, found)
    return found


def ensure_image(ctx: Context, ref: str, via: str) -> bool:
    """Makes the image present by digest. True when it was pulled now, and so belongs to labwipe."""
    found = inspect_image(ctx, ref)
    if found is not None:
        check_present(ctx, ref, found)
        return False
    if ref.startswith("sha256:"):
        raise Refused(f"the image {ref} is not on this engine and cannot be pulled by id")
    pulled = [item for item in ctx.state.pulled() if item.ref != ref]
    ctx.state.save_pulled([*pulled, Pulled(ref, via, 0, ctx.now())])
    ctx.say(f"pulling {ref.split('@', maxsplit=1)[0]}")
    try:
        found = pull(ctx, ref)
    except EngineError, Refused:
        if inspect_image(ctx, ref) is None:
            ctx.state.save_pulled(pulled)
        raise
    size = found.get("Size")
    ctx.state.save_pulled(
        [*pulled, Pulled(ref, via, size if isinstance(size, int) and size else 1, ctx.now())]
    )
    return True


def declared_volumes(ctx: Context, ref: str) -> list[str]:
    """Folders that an image would give an unlabeled volume of its own."""
    found = inspect_image(ctx, ref)
    return sorted(mapping(found, "Config", "Volumes")) if found else []
