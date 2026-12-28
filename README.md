<img src=".github/logo.svg" width="72" height="72" alt="">

# labwipe

Start practice labs with vulnerable applications in Docker that nobody else can reach and that cannot reach out, and remove them without a trace.

Not released yet.

## Install and update

```sh
uv tool install git+https://github.com/umpty/labwipe@release
uv tool upgrade labwipe
```

As a library: `uv add git+https://github.com/umpty/labwipe --branch release`, and `uv lock --upgrade-package labwipe` to update.

## Usage

```sh
labwipe world
```

```python
from labwipe import greet

greet("world")
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
