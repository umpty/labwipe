<img src=".github/logo.svg" width="72" height="72" alt="">

# labwipe

Start practice labs with vulnerable applications in Docker that nobody else can reach and that cannot reach out, and remove them without a trace.

## Install and update

Needs Docker Engine 28.0 or newer, on this computer: Docker 28 or 29 on Linux, or a Docker Desktop that ships Engine 28 or newer. Docker 27 and older get a refusal that names the version, because there a computer next to you can reach ports published to 127.0.0.1.

```sh
uv tool install git+https://github.com/umpty/labwipe@release
uv tool upgrade labwipe
```

It needs the `docker` command, `git` for the install line, and Python 3.15 (uv fetches it). It was tested on Linux only (Engine 28.5.2 and 29). macOS and Docker Desktop were not tested.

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
id d52ed758   18,410 tries, none got through
$ labwipe remove --all
removed 2 containers, 2 networks, 0 volumes, 2 images (60 MB). Nothing left.
```

`start` opens the lab on 127.0.0.1 only, and then tries to break the promise. It connects from this computer to its own address on the local network, from another container to every address of this computer and every Docker gateway, and from inside the lab to this computer, its router and the internet, on the common ports (`--full`: all 65,535), over TCP, with a DNS question over UDP and two names to resolve. When one try gets through, or one could not be made, the lab is removed again and the exit code is 3.

`remove` takes the objects that carry the labels of labwipe, a name of exactly the form it gives and the same id, and nothing else: a container you made from a committed lab image stays, with its data. It reads Docker again, and says `Nothing left.` only when Docker has nothing of it and no pull of its can still arrive. Images that were there before stay, and so does an image that has a tag of yours or that a container uses; it says so. It also compares the engine with how it was before the first lab: what you had is still there.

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

## What a compose file may hold

`labwipe start --from DIR` reads `docker-compose.yml`, `docker-compose.yaml`, `compose.yml` or `compose.yaml` in DIR, and tells every problem it finds at once, each with the service and the key.

- Allowed: `image` (by digest, or a tag with `--pin-tags`), `environment` with plain values, `command`, `entrypoint`, `user`, `ports` (TCP only), `volumes` that are named, declared at the top and used by one service, and the top level `services`, `volumes`, `networks` (the default one), `name` and `x-` keys. `depends_on`, `restart`, `healthcheck`, `networks`, `labels` and the limit keys (`deploy`, `mem_limit`, `cpus`) are accepted and ignored: labwipe sets 384 MB and half a processor for each service, at most 5 services.
- Refused, by name: `build`, `include`, `extends`, `env_file`, `secrets`, `configs`, `links`, `privileged`, `cap_add`, `devices`, host `pid`, `ipc` and `network_mode`, bind mounts, `$` anywhere in a value, and every key not listed.
- An image that has no build for this processor is refused by name before anything is pulled when it is published with a list of builds, as most images for more than one processor are. An image published as one single build is refused only after its pull, and the pulled image stays until `remove --all`.

A file that says `build: .` and `volumes: [./data:/var/lib/mysql]` is repaired like this, here with two images that exist for both arm64 and amd64:

```yaml
services:
  web:
    image: erev0s/vampi:latest
    ports: ["5000"]
    environment:
      MODE: lab
  db:
    image: mariadb:10
    environment:
      MARIADB_ROOT_PASSWORD: lab
    volumes:
      - data:/var/lib/mysql
volumes:
  data:
```

and started with `labwipe start --from DIR --pin-tags`.

## What the proof sees, and what it does not

The tries come from this computer and from containers on this engine. There is no second computer, so a neighbour on your network is played in a test, not in every start: the `prove` workflow runs the engine in a container, puts a second container next to it that adds routes through it, and tries the lab from there, on Docker 28 and 29, with the default settings, with `DOCKER_INSECURE_NO_IPTABLES_RAW`, `allow-direct-routing` and `nat-unprotected`, and after `iptables -t raw -F`. A container on a bridge network does not meet the same firewall rules as a computer next to you, so a start can say that nothing got through while a changed firewall lets a neighbour in. For that reason the proxy in front of the lab closes every connection that does not come from the gateway of its own network, and `start` refuses an engine that says `DOCKER_INSECURE_NO_IPTABLES_RAW` is set.

One pair of settings on Docker 28 defeats what labwipe can see: `allow-direct-routing` set to true together with an address translation rule for your local network (`MASQUERADE`, as on a computer that shares its connection). A neighbour then arrives at the proxy with the address of the gateway, the proxy lets it in, and `check` says nothing. Do not run labs on such a computer. With default settings and the same rule nothing got through.

Not tried: UDP ports (a DNS question from inside only), IPv6 neighbours, Docker Desktop, Colima and OrbStack, `live-restore`.

A lab is open on 127.0.0.1 to every program on this computer, and to a web page in your own browser: a page can send requests to `http://127.0.0.1:PORT`. Open labs only for as long as you need them. A lab is not a sandbox against a hostile image: images are pinned by digest, run without most capabilities and under limits, and the proof is about the network.

## Development

```sh
make check
```

`make prove` runs the proof against a real Docker Engine, as the `prove` workflow does. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
