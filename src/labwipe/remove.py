import re
from dataclasses import dataclass, field

from labwipe import marks
from labwipe.context import Context
from labwipe.engine import EngineError, labels_of, name_of, object_id
from labwipe.images import inspect_image
from labwipe.jsonview import sequence, text
from labwipe.state import Pulled

KINDS = ("container", "network", "volume")
NOT_LOOKED_AT = (
    "the build cache",
    "other Docker engines and contexts",
    "files outside Docker",
    "layers of a pull that was interrupted",
)
REMOVE_WAIT = 90.0
SETTLE = 1.0


@dataclass(frozen=True)
class Selection:
    """What to remove: every lab, one lab by id, or the labs of one kind."""

    instance: str | None = None
    lab: str | None = None

    def matches(self, found: dict[str, str], name: str) -> bool:
        their = marks.instance_of(found, name)
        if their is None:
            return False
        if self.instance is not None and their != self.instance:
            return False
        return self.lab is None or found.get(marks.LAB) == self.lab

    @property
    def everything(self) -> bool:
        return self.instance is None and self.lab is None


@dataclass
class Found:
    objects: dict[str, list[dict[str, object]]]
    images: list[Pulled]


@dataclass
class Report:
    counts: dict[str, int] = field(
        default_factory=lambda: {"container": 0, "network": 0, "volume": 0, "image": 0}
    )
    freed: int = 0
    kept: list[str] = field(default_factory=list)
    left: list[str] = field(default_factory=list)
    gone: list[str] = field(default_factory=list)
    alarms: list[str] = field(default_factory=list)
    removed_ids: set[str] = field(default_factory=set)
    dry_run: bool = False

    @property
    def clean(self) -> bool:
        return not self.left and not self.alarms


def eligible_images(ctx: Context, *, keep_fetched: bool) -> list[Pulled]:
    """Images that labwipe pulled and may remove for this selection."""
    wanted = ("start",) if keep_fetched else ("start", "fetch")
    return [image for image in ctx.state.pulled() if image.via in wanted]


def gather(ctx: Context, selection: Selection, *, keep_fetched: bool) -> Found:
    objects: dict[str, list[dict[str, object]]] = {}
    for kind in KINDS:
        objects[kind] = [
            item
            for item in ctx.engine.owned(kind, selection.instance)
            if selection.matches(labels_of(item), name_of(item))
        ]
    images = eligible_images(ctx, keep_fetched=keep_fetched)
    return Found(objects, images)


def still_ours(ctx: Context, kind: str, item: dict[str, object], selection: Selection) -> bool:
    """Reads the object again right before it is removed, and judges it by its labels only."""
    again = ctx.engine.inspect(kind, [object_id(kind, item)])
    return bool(again) and selection.matches(labels_of(again[0]), name_of(again[0]))


def remove_objects(ctx: Context, found: Found, selection: Selection, report: Report) -> None:
    for kind in KINDS:
        for item in found.objects[kind]:
            ident = object_id(kind, item)
            if not still_ours(ctx, kind, item, selection):
                report.kept.append(f"{name_of(item)} no longer has the labels of labwipe")
                continue
            if run_removal(ctx, kind, ident):
                report.removed_ids.add(ident)
                report.counts[kind] += 1


def run_removal(ctx: Context, kind: str, ident: str) -> bool:
    if kind == "container":
        args = ["container", "rm", "--force", "--volumes", ident]
    else:
        args = [kind, "rm", ident]
    result = ctx.engine.call(*args, check=False, timeout=REMOVE_WAIT)
    if result.code != 0:
        first = next((row for row in result.err.splitlines() if row.strip()), "no message")
        ctx.say(f"could not remove {kind} {ident[:12]}: {first.strip()[:200]}")
    return result.code == 0


def in_use(ctx: Context, ignore: set[str] | None = None) -> set[str]:
    """Ids of images that any container, of labwipe or not, still uses."""
    ids = [ident for ident in ctx.engine.ids("container") if ident not in (ignore or set())]
    return {text(item, "Image") for item in ctx.engine.inspect("container", ids)}


def user_tags(image: dict[str, object]) -> list[str]:
    """Names of the image that somebody gave it with a tag. A name by digest is ours."""
    return [
        str(tag)
        for tag in sequence(image, "RepoTags")
        if "@" not in str(tag) and not str(tag).endswith(":<none>")
    ]


def read_running(ctx: Context) -> list[str] | None:
    """Read before the images are looked at, so that a pull cannot end in between."""
    try:
        return ctx.processes()
    except OSError:
        return None


def pull_may_come(running: list[str] | None, image: Pulled) -> str:
    """Why an image that is not there yet may still arrive, or an empty string."""
    if running is None:
        return "the running processes could not be read, so a pull may still come"
    for row in running:
        if image.ref in row and re.search(r"\bpull\b", row):
            return "a pull is still running, run labwipe remove again when it is done"
    return ""


def remove_images(ctx: Context, found: Found, report: Report) -> None:
    pulled = ctx.state.pulled()
    running = read_running(ctx)
    busy = in_use(ctx)
    for image in found.images:
        present = inspect_image(ctx, image.ref)
        name = image.ref.split("@")[0]
        if present is None:
            if image.pending and (why := pull_may_come(running, image)):
                report.left.append(f"image {name}: {why}")
                continue
            pulled = [item for item in pulled if item.ref != image.ref]
            continue
        ident = text(present, "Id")
        if user_tags(present):
            report.kept.append(f"{name} has a tag of yours")
            continue
        if ident in busy:
            report.kept.append(f"{image.ref.split('@')[0]} is used by another container")
            continue
        size = present.get("Size")
        result = ctx.engine.call("image", "rm", image.ref, check=False, timeout=REMOVE_WAIT)
        gone = inspect_image(ctx, image.ref) is None
        if result.code == 0 and gone:
            pulled = [item for item in pulled if item.ref != image.ref]
            report.counts["image"] += 1
            report.freed += size if isinstance(size, int) else 0
            report.removed_ids.add(ident)
    ctx.state.save_pulled(pulled)


def compare_with_baseline(ctx: Context, report: Report) -> None:
    baseline = ctx.state.baseline()
    if baseline is None:
        return
    current = {
        "container": set(ctx.engine.ids("container")),
        "network": set(ctx.engine.ids("network")),
        "volume": set(ctx.engine.ids("volume")),
        "image": set(ctx.engine.image_ids()),
    }
    before = {
        "container": baseline.containers,
        "network": baseline.networks,
        "volume": baseline.volumes,
        "image": baseline.images,
    }
    for kind, names in before.items():
        for ident in sorted(names - current[kind]):
            if ident in report.removed_ids:
                report.alarms.append(f"removed a {kind} that was there before: {ident[:19]}")
            else:
                report.gone.append(f"{kind} {ident[:19]}")


def verify_left(ctx: Context, selection: Selection, report: Report, *, keep_fetched: bool) -> None:
    """Reads the engine again and lists whatever labwipe made and is still there."""
    for kind in KINDS:
        for item in ctx.engine.owned(kind, selection.instance):
            if selection.matches(labels_of(item), name_of(item)):
                report.left.append(f"{kind} {name_of(item) or object_id(kind, item)[:19]}")
    kept = " ".join(report.kept)
    for image in eligible_images(ctx, keep_fetched=keep_fetched):
        if inspect_image(ctx, image.ref) is not None and image.ref.split("@")[0] not in kept:
            report.left.append(f"image {image.ref.split('@')[0]}")


def tidy_state(ctx: Context) -> None:
    anything = any(ctx.engine.owned(kind) for kind in KINDS)
    if not anything and not ctx.state.pulled():
        ctx.state.forget_baseline()
        ctx.state.tidy()


def note_fetched(ctx: Context, report: Report, *, keep_fetched: bool) -> None:
    if not keep_fetched:
        return
    stays = [i for i in ctx.state.pulled() if i.via == "fetch" and inspect_image(ctx, i.ref)]
    if stays:
        report.kept.append(f"{len(stays)} fetched images stay, labwipe remove --all removes them")


def remove(
    ctx: Context, selection: Selection, *, keep_fetched: bool, dry_run: bool = False
) -> Report:
    report = Report(dry_run=dry_run)
    found = gather(ctx, selection, keep_fetched=keep_fetched)
    note_fetched(ctx, report, keep_fetched=keep_fetched)
    if dry_run:
        for kind in KINDS:
            report.counts[kind] = len(found.objects[kind])
        going = {object_id("container", item) for item in found.objects["container"]}
        busy = in_use(ctx, going)
        for image in found.images:
            present = inspect_image(ctx, image.ref)
            if present is None:
                continue
            if text(present, "Id") in busy:
                report.kept.append(f"{image.ref.split('@')[0]} is used by another container")
            else:
                report.counts["image"] += 1
        return report
    remove_objects(ctx, found, selection, report)
    remove_images(ctx, found, report)
    ctx.sleep(SETTLE)
    verify_left(ctx, selection, report, keep_fetched=keep_fetched)
    compare_with_baseline(ctx, report)
    if report.clean:
        tidy_state(ctx)
    return report


def remove_instance(ctx: Context, instance: str, *, keep_fetched: bool) -> Report:
    try:
        return remove(ctx, Selection(instance=instance), keep_fetched=keep_fetched)
    except EngineError as error:
        ctx.say(f"could not clean up lab {instance}: {error}; run labwipe remove --all")
        raise
