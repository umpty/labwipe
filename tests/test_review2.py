# ruff: noqa: E501
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from labwipe import cli, commands, compose
from labwipe.context import Context
from labwipe.deploy import start_lab
from labwipe.engine import Engine, Problems, Refused, Result, require_usable
from labwipe.remove import Selection, remove
from labwipe.running import instances
from labwipe.state import Pulled
from tests.fake_docker import Fake
from tests.test_lab import free_port, lab

GOOD = "a" * 64
OUTSIDE = "[../o.yml]"

# fmt: off
WAYS: dict[str, bytes] = {
    "plain": f"include: {OUTSIDE}\nservices: {{}}\n".encode(),
    "escaped letter": f'"inc\\u006cude": {OUTSIDE}\nservices: {{}}\n'.encode(),
    "escaped extends": b'services:\n  a:\n    image: x\n    "\\x65xtends": {file: ../o.yml, service: b}\n',
    "explicit key": f"? include\n: {OUTSIDE}\nservices: {{}}\n".encode(),
    "explicit extends": b"services:\n  a:\n    image: x\n    ? extends\n    : {file: ../o.yml}\n",
    "alias as key": f"x-k: &k include\n*k : {OUTSIDE}\nservices: {{}}\n".encode(),
    "colon on the next line in braces": b"services:\n  a: {image: x, extends\n   : {file: ../o.yml, service: b}}\n",
    "byte order mark": b"\xef\xbb\xbf" + f"include: {OUTSIDE}\nservices: {{}}\n".encode(),
    "utf-16": f"include: {OUTSIDE}\nservices: {{}}\n".encode("utf-16"),
    "a server": b'"inc\\u006cude": http://example.invalid/x.git\nservices: {}\n',
    "an oci address": b"include: oci://example.invalid/x:1\nservices: {}\n",
    "through a merge key": b"x-b: &b\n  extends: {service: b}\nservices:\n  a:\n    <<: *b\n    image: x\n",
    "through a list of merge keys": b"x-b: &b {extends: {service: b}}\nx-c: &c {restart: no}\nservices:\n  a:\n    <<: [*c, *b]\n    image: x\n",
    "merge tag on services": b"!!merge services:\n  name:\n    extends: {file: ../o.yml, service: victim}\n",
    "merge tag on services in braces": b"!!merge services: {version: {extends: {file: ../o.yml, service: v}}}\n",
    "merge tag written in full": b"!<tag:yaml.org,2002:merge> services:\n  name:\n    extends: {file: ../o.yml, service: victim}\n",
    "merge tag on a quoted key": b'!!merge "services":\n  name:\n    extends: {file: ../o.yml, service: victim}\n',
    "merge tag and a server": b"!!merge services:\n  name:\n    extends: {file: http://example.invalid/y.git, service: v}\n",
    "a key with another tag": b"!!int services:\n  n: {image: x}\n",
    "in json": b'{"include": ["x.yml"], "services": {}}',
    "tagged": b"include: !reset [../o.yml]\nservices: {}\n",
    "env_file": b"services:\n  a:\n    image: x\n    env_file: ../outside.env\n",
    "env_file in the folder": b"services:\n  a:\n    image: x\n    env_file: [local.env]\n",
    "secrets": b"secrets:\n  s: {file: ./s.txt}\nservices: {}\n",
    "service secrets": b"services:\n  a:\n    image: x\n    secrets: [s]\n",
    "configs": b"configs:\n  c: {file: ./c.txt}\nservices: {}\n",
    "service configs": b"services:\n  a:\n    image: x\n    configs: [c]\n",
    "an unknown key": b"services:\n  a:\n    image: x\n    surprise: 1\n",
    "an unknown top key": b"surprise: 1\nservices: {}\n",
    "two documents": b"services: {}\n---\nservices: {}\n",
    "not a mapping": b"- a\n- b\n",
    "empty": b"",
    "not yaml": b"services: [\n",
    "a key that is a list": b"? [a, b]\n: c\nservices: {}\n",
    "invalid bytes": b"services: {a: \xff\xfe\xfd}\n\x00",
}
# fmt: on


@pytest.mark.parametrize("way", sorted(WAYS))
def test_every_way_to_read_outside_the_folder_is_refused_before_docker_sees_the_file(
    ctx: Context, fake: Fake, tmp_path: Path, way: str
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(WAYS[way])
    with pytest.raises(Refused):
        compose.load(ctx, tmp_path, pin_tags=False)
    assert not any(call[0] in ("compose", "buildx") for call in fake.calls)


def test_the_refusal_names_the_key_and_the_reason(ctx: Context, tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(WAYS["escaped letter"])
    with pytest.raises(Refused, match="include is refused: it reads files and servers outside"):
        compose.load(ctx, tmp_path, pin_tags=False)
    (tmp_path / "docker-compose.yml").write_bytes(WAYS["explicit extends"])
    with pytest.raises(Refused, match="a: extends is refused: it reads files"):
        compose.load(ctx, tmp_path, pin_tags=False)
    (tmp_path / "docker-compose.yml").write_bytes(WAYS["env_file in the folder"])
    with pytest.raises(Refused, match="a: env_file is refused"):
        compose.load(ctx, tmp_path, pin_tags=False)


def test_a_loop_of_merge_keys_ends(ctx: Context, tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  a: &a\n    <<: *a\n")
    with pytest.raises(Refused, match="not a mapping"):
        compose.load(ctx, tmp_path, pin_tags=False)


def test_a_file_with_anchors_merges_and_extensions_and_the_word_include_in_a_value_passes(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(
        b"x-defaults: &d\n  restart: always\nservices:\n  a:\n    <<: *d\n    image: x\n"
        b"    x-note: fine\n    environment: {NOTE: 'we include: all'}\n    ports: ['80']\n"
    )
    fake.compose = {
        "services": {
            "a": {
                "image": f"x@sha256:{GOOD}",
                "environment": {"NOTE": "we include: all"},
                "ports": [{"target": 80}],
            }
        }
    }
    assert compose.load(ctx, tmp_path, pin_tags=False).services[0].env == (
        ("NOTE", "we include: all"),
    )
    assert any(call[0] == "compose" for call in fake.calls)


def test_a_link_to_nothing_is_a_refusal_not_a_crash(ctx: Context, tmp_path: Path) -> None:
    (tmp_path / "compose.yml").symlink_to(tmp_path / "nowhere.yml")
    with pytest.raises(Refused, match="link"):
        compose.load(ctx, tmp_path, pin_tags=False)


# a lab of which one container has stopped


def test_a_lab_with_one_stopped_container_is_not_running(ctx: Context, fake: Fake) -> None:
    start_lab(ctx, lab("dvwa"), free_port())
    assert [one.running for one in instances(ctx)] == [True]
    database = next(c for c in fake.containers.values() if str(c["Name"]).endswith("-db"))
    database["State"] = {"Running": False}
    assert [one.running for one in instances(ctx)] == [False]


def test_check_says_stopped_for_a_lab_with_one_stopped_container_and_leaves_it(
    ctx: Context, fake: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    started = start_lab(ctx, lab("dvwa"), free_port())
    next(c for c in fake.containers.values() if str(c["Name"]).endswith("-db"))["State"] = {
        "Running": False
    }
    monkeypatch.setattr(commands, "make_context", lambda *, strict: ctx)  # noqa: ARG005
    assert cli.main(["check"]) == 1
    assert (
        f"{started.instance}  dvwa  stopped, labwipe reset {started.instance}"
        in capsys.readouterr().out
    )
    assert len(fake.containers) == 3
    assert cli.main(["check", "--json"]) == 1
    assert '"stopped": true' in capsys.readouterr().out


def test_the_tag_of_the_user_is_said_on_every_remove_until_the_image_is_gone(
    ctx: Context, fake: Fake
) -> None:

    started = start_lab(ctx, lab("vampi"), free_port())
    ref = lab("vampi").services[0].image
    fake.images[ref]["RepoTags"] = ["erev0s/vampi:latest"]
    selection = Selection(instance=started.instance)
    for _ in range(2):
        report = remove(ctx, selection, keep_fetched=True)
        assert report.clean
        assert any("vampi has a tag of yours" in row for row in report.kept)
    assert ref in fake.images
    del fake.images[ref]
    last = remove(ctx, selection, keep_fetched=True)
    assert last.kept == []
    assert ctx.state.pulled() == []


def test_a_removal_that_failed_is_not_counted(ctx: Context, fake: Fake) -> None:
    started = start_lab(ctx, lab("vampi"), free_port())
    fake.do_network_rm = lambda _args: Result(1, "", "Error: in use")  # type: ignore[method-assign, assignment]
    report = remove(ctx, Selection(instance=started.instance), keep_fetched=True)
    assert report.counts["network"] == 0
    assert not report.clean


def test_the_refusal_names_the_version_to_update_to(fake: Fake) -> None:

    fake.version = "27.3.1"
    with pytest.raises(Refused, match=r"Engine 28\.0 or newer"):
        require_usable(Engine(fake))


def test_the_processes_are_read_before_the_images_are_looked_at(ctx: Context, fake: Fake) -> None:

    ref = "alpine@sha256:" + "9" * 64
    ctx.state.save_pulled([Pulled(ref, "start", 0, 1.0)])

    def arrives_while_reading() -> list[str]:
        fake.add_image(ref)
        return [f"docker pull {ref}"]

    ctx.processes = arrives_while_reading
    report = remove(ctx, Selection(), keep_fetched=False)
    assert report.clean
    assert report.counts["image"] == 1


@pytest.mark.parametrize(
    ("source", "key"),
    [
        (b"services:\n  a:\n    build: {context: ../elsewhere}\n", "build"),
        (b"services:\n  a:\n    build: .\n", "build"),
        (b"services:\n  a:\n    image: x\n    links: [b]\n", "links"),
    ],
)
def test_keys_that_docker_does_not_act_on_are_told_with_the_rest_after_it_has_read_the_file(
    ctx: Context, fake: Fake, tmp_path: Path, source: bytes, key: str
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(source)
    fake.compose = {"services": {"a": {"image": "x", "ports": [{"target": 80}]}}}
    with pytest.raises(Refused, match=f"a: {key} is refused"):
        compose.load(ctx, tmp_path, pin_tags=False)


def test_every_problem_that_can_be_found_is_told_at_once(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  web:\n    build: .\n")
    fake.compose = {
        "services": {
            "web": {
                "build": {"context": "."},
                "environment": {"A": "$HOME"},
                "volumes": [{"type": "bind", "source": "/etc", "target": "/mnt"}],
                "command": "run ${X}",
            },
            "Bad_Name": {"image": "x:1", "privileged": True, "ports": [{"target": 80}]},
        },
        "networks": {"mine": {}},
    }
    with pytest.raises(Problems) as caught:
        compose.load(ctx, tmp_path, pin_tags=False)
    rows = caught.value.rows
    wanted = [
        "web: build is refused",
        "web: environment A uses a variable",
        "web: command uses a variable",
        "web: a bind mount is refused",
        "web: there is no image",
        "Bad_Name: privileged is refused",
        "Bad_Name: the image x:1 is not pinned by digest",
        "Bad_Name: a service name must be",
        "the network mine is not supported",
    ]
    for item in wanted:
        assert any(row.startswith(item) for row in rows), (item, rows)
    assert len(rows) == len(set(rows))


def test_the_command_prints_each_problem_on_a_line_of_its_own(
    engine: Fake, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  a:\n    build: .\n")
    engine.compose = {"services": {"a": {"build": ".", "privileged": True}}}
    assert cli.main(["start", "--from", str(tmp_path)]) == 1
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("labwipe: ")
    assert "4 problems, each to repair" in lines[0]
    assert lines[1:] == [
        "  a: build is refused: an image that is built here is not pinned by digest",
        "  a: privileged is refused: a privileged container is not isolated",
        "  a: there is no image",
        "  no service publishes a TCP port, so there is nothing to open",
    ]


def test_an_image_for_another_processor_is_said_by_name_before_anything_is_pulled(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  web:\n    image: x\n")
    ref = f"vulhub/struts2@sha256:{GOOD}"
    fake.platforms[ref] = ["amd64"]
    fake.compose = {
        "services": {
            "web": {"image": ref, "ports": [{"target": 80}]},
            "db": {"image": f"mariadb@sha256:{'b' * 64}", "ports": [{"target": 3306}]},
        }
    }
    fake.platforms[f"mariadb@sha256:{'b' * 64}"] = ["amd64", "arm64"]
    with pytest.raises(Problems) as caught:
        compose.load(ctx, tmp_path, pin_tags=False)
    assert caught.value.rows == [
        "web: the image vulhub/struts2 has no build for linux/arm64, only linux/amd64"
    ]
    assert not any(call[0] in ("pull", "create") for call in fake.calls)


def test_an_image_for_this_processor_or_one_that_cannot_be_asked_passes(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  web:\n    image: x\n")
    ref = f"vulhub/ok@sha256:{GOOD}"
    fake.platforms[ref] = ["amd64", "arm64"]
    fake.compose = {"services": {"web": {"image": ref, "ports": [{"target": 80}]}}}
    assert compose.load(ctx, tmp_path, pin_tags=False).services[0].image == ref
    fake.platforms.clear()
    assert compose.load(ctx, tmp_path, pin_tags=False).services[0].image == ref


def test_an_advice_for_a_stopped_lab_depends_on_where_the_lab_came_from(
    ctx: Context, fake: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    imported = replace(lab("vampi"), name="from-a-folder")
    started = start_lab(ctx, imported, free_port())
    for item in fake.containers.values():
        item["State"] = {"Running": False}
    monkeypatch.setattr(commands, "make_context", lambda *, strict: ctx)  # noqa: ARG005
    assert cli.main(["check"]) == 1
    assert f"stopped, labwipe remove {started.instance}" in capsys.readouterr().out


def test_a_link_next_to_a_good_file_is_a_refusal_and_not_a_silent_choice_of_the_other(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    real = tmp_path / "real.yml"
    real.write_text("services: {}\n")
    (tmp_path / "docker-compose.yml").symlink_to(real)
    (tmp_path / "compose.yaml").write_text("services: {}\n")
    with pytest.raises(Refused, match=r"docker-compose\.yml is a link"):
        compose.load(ctx, tmp_path, pin_tags=False)
    assert not any(call[0] == "compose" for call in fake.calls)


def test_the_example_of_the_readme_is_accepted_by_the_reader() -> None:
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    example = re.search(r"```yaml\n(.*?)```", readme, re.DOTALL)
    assert example is not None
    assert compose.judge_raw(example.group(1).encode(), "docker-compose.yml") == []


def test_every_problem_of_a_kind_in_a_service_is_told_not_only_the_first(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  dvwa:\n    image: x\n")
    fake.compose = {
        "services": {
            "dvwa": {
                "image": f"x@sha256:{GOOD}",
                "environment": {
                    "A": "$ONE",
                    "B": "${TWO}",
                    "C": "fine",
                    "D": "x$THREE",
                    "E": None,
                    "bad name": "1",
                },
                "volumes": [
                    {"type": "bind", "source": "/etc", "target": "/a"},
                    {"type": "volume", "source": "nothing", "target": "relative"},
                    {"type": "tmpfs", "target": "/run"},
                ],
                "ports": [{"target": 80}, {"target": "x"}, {"target": 0}],
            }
        }
    }
    with pytest.raises(Problems) as caught:
        compose.load(ctx, tmp_path, pin_tags=False)
    rows = caught.value.rows
    for key in ("A", "B", "D"):
        assert f"dvwa: environment {key} uses a variable, which is not supported" in rows
    assert "dvwa: environment E takes its value from this computer" in rows
    assert "dvwa: 'bad name' is not a name of an environment variable" in rows
    assert "dvwa: a bind mount is refused, only named volumes are allowed" in rows
    assert "dvwa: a tmpfs mount is refused, only named volumes are allowed" in rows
    assert "dvwa: the volume nothing is not declared" in rows
    assert "dvwa: 'relative' is not an absolute path" in rows
    assert "dvwa: the port 'x' is not a number from 1 to 65535" in rows
    assert "dvwa: the port 0 is not a number from 1 to 65535" in rows
    assert not any("environment C" in row for row in rows)


def test_a_file_that_was_refused_is_refused_still_and_one_that_passed_passes(
    ctx: Context, fake: Fake, tmp_path: Path
) -> None:
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  a:\n    image: x\n")
    base = {"image": f"x@sha256:{GOOD}", "ports": [{"target": 80}]}
    fine: list[dict[str, Any]] = [
        {},
        {"environment": {"A": "1"}},
        {"volumes": [{"type": "volume", "source": "d", "target": "/x"}]},
        {"ports": [{"target": 80}, {"target": 53, "protocol": "udp"}]},
    ]
    broken: list[dict[str, Any]] = [
        {"environment": {"A": "$B"}},
        {"environment": ["NOVALUE"]},
        {"volumes": [{"type": "bind", "source": "/", "target": "/x"}]},
        {"volumes": [{"type": "volume", "source": "d", "target": "x"}]},
        {"ports": [{"target": "x"}]},
    ]
    for change in fine:
        fake.compose = {"services": {"a": {**base, **change}}, "volumes": {"d": {}}}
        assert compose.load(ctx, tmp_path, pin_tags=False).services
    for change in broken:
        fake.compose = {"services": {"a": {**base, **change}}, "volumes": {"d": {}}}
        with pytest.raises(Problems):
            compose.load(ctx, tmp_path, pin_tags=False)
