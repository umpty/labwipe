# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.14 or newer
- make and jq
- `make setup` installs the rest

## Proof against a real engine

```sh
make prove
```

runs `tests/prove/prove_engine.py` against the Docker Engine of this computer: it needs Engine 28 or newer on Linux, pulls the five labs, builds two small images of its own (one that tries to get out), and compares the engine before and after every step with plain docker commands. The `prove` workflow runs it on a worker of GitHub. It is not part of `make check`.

Do not run it on a computer where Docker holds things you care about: it creates and removes containers, networks and volumes, always through the labels of labwipe, and it makes four objects with names and labels like those of labwipe to prove that they stay.

## Notes

- The two scripts that run inside the helper image (`probe_script.py`, `forward_script.py`) are written for the Python of that image (3.13). `ruff format` for 3.15 rewrites `except A, B:` into a form that 3.13 does not read: write one exception type there. A test checks this.
