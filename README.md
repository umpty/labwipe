<img src=".github/logo.svg" width="72" height="72" alt="">

# labwipe

Start practice labs with vulnerable applications in Docker that nobody else can reach and that cannot reach out, and remove them without a trace.

Not released yet.

## Install and update

```sh
uv tool install git+https://github.com/umpty/labwipe@release
uv tool upgrade labwipe
```

It needs Docker Engine 28 or newer on this computer, and the `docker` command. Linux and macOS, Python 3.15.

## Usage

```
$ labwipe list
juice-shop   web           119 MB   arm64 amd64
dvwa         web, php      317 MB   arm64 amd64
vampi        api            43 MB   arm64 amd64
webgoat      web, java     303 MB   arm64 amd64
dvga         graphql       419 MB   amd64
$ labwipe start vampi
http://127.0.0.1:18001   checked: not reachable from the network, no internet
id d52ed758   589,848 tries, none got through
$ labwipe remove --all
removed 2 containers, 2 networks, 0 volumes, 2 images (60 MB). Nothing left.
```

`start` opens the lab on 127.0.0.1 only, and then tries to break the promise. It connects from this computer to its own address on the local network, from another container to every address of this computer and every Docker gateway, and from inside the lab to this computer, its router and the internet, on the common ports (`--full`: all 65,535), over TCP, with a DNS question over UDP and two names to resolve. When one try gets through, or one could not be made, the lab is removed again and the exit code is 3.

`remove` takes the objects that carry the labels of labwipe and nothing else, reads Docker again, and says `Nothing left.` only when that is true. Images that were there before stay. It also compares the engine with how it was before the first lab: what you had is still there.

| Command | Does |
|---|---|
| `labwipe list` | The labs, and the ones running. `--json` |
| `labwipe fetch vampi` or `--all` | Pulls the images by digest, for use without internet |
| `labwipe start LAB` | Starts and proves. `--port`, `--full`, `--json` |
| `labwipe start --from DIR` | A lab from a compose file. Refused when it would weaken the isolation. `--pin-tags` takes the digest a tag has now |
| `labwipe check [ID]` | Proves it again. A lab that fails is removed |
| `labwipe reset ID` | Removes a lab and starts it new on the same port |
| `labwipe remove ID`, `LAB` or `--all` | Removes. `--dry-run`, `--yes` |

Exit codes: 0 done, 1 failed or refused, 2 wrong usage, 3 isolation not proven (the lab was removed).

## What is not tried

Only TCP ports are tried from outside, and UDP only as a DNS question from inside. Another computer on the network is not available to labwipe: the tries come from this computer and from containers, which pass the same firewall rules. A lab is not a sandbox against a hostile image: images are pinned by digest, run without capabilities and under limits, and the proof is about the network.

## Development

```sh
make check
```

`make prove` runs the proof against a real Docker Engine, as the `prove` workflow does. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
