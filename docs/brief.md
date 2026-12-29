# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md), with the part on scope of [security-tool.md](https://github.com/umpty/handbook/blob/main/blueprints/security-tool.md) |
| Stack | python |
| Owner | ssl |

## Problem

Practice labs are applications that are meant to be broken into. The ways to start them put the whole network at risk: a published port without an address is open to everybody next to you, and a lab with the default network can call out to the internet, the host and the router. And removing one is never complete: images, networks and volumes stay behind, and a clean-up by name or by prune takes things that are not yours.

## Users

People who practise or teach security on their own computer or a laptop in a café or a classroom: students, testers, trainers. They have Docker and know a terminal. They want DVWA or Juice Shop for an hour and no leftovers.

## Prior art

Run on 2026-12-28 in containers, with the limits of the owner's Docker (2 GB, 3 processors for everything of this project).

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| Vulhub (335 environments) | Used: `flask/ssti` with `docker compose up`, then `down` | One folder per vulnerability, with an explanation | Published as `0.0.0.0:8000->8000/tcp`, so it is open to the network (`docker ps` shows it). The image is for x86 only and ran emulated on arm64. `down` left the 1.35 GB image. Tags, no digests | The folders, as input for `start --from`, refused when they would break the isolation |
| DVWA, its own `compose.yml` | Read, and its image run by hand with the same limits as ours | Published on `127.0.0.1`. Image for arm64 and amd64 | No limits, a default network with a way out to the internet and the host, a volume that stays after `down`. Docker before 28 lets the local segment reach `127.0.0.1` ports | The image and its configuration |
| BYOB | Read | One page with ten labs, a `nuke` command | One star, last change April 2026, no license, old images without a digest | The idea of one command to remove all |
| pentestlab (eystsen) | Read | Script with well known applications | Last change February 2024, edits `/etc/hosts` | Nothing |
| Exegol | Read | A very good set of attack tools | Not targets | Nothing: out of scope |

## What makes this one worth using

1. A lab can be reached from this computer only and cannot reach out, and every start proves it with tries from three places, instead of trusting a flag. A lab that cannot be proven is removed again and the command says so with exit code 3.
2. `remove` takes only what carries its own labels, by Docker ids, and reads Docker again. It says what is left, what it kept (an image another container uses, an image you had before) and what it did not look at. What the engine had before the first lab is compared with what it has after.

## Stack

Python, glue around the `docker` command: the users are people who have Docker and a terminal, the work is calls and parsing ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3). No dependencies. Rust or Go would give a single binary but nothing the work needs; start time stays under the budget with lazy imports.

## Isolation

- The lab network is `internal` and has the gateway mode `isolated`: no address on this computer, no way out. A port published from such a network does not work (tried on Docker 29.4.2 on 2026-12-28: the answer never comes), so a small proxy container sits on a second network and forwards to the lab. Only the proxy is published, on `127.0.0.1`.
- Docker Engine 28 or newer is required: before it, computers on the same network segment could reach ports published to `127.0.0.1`.
- The engine must be on this computer, with Linux containers. An engine that reports `DOCKER_INSECURE_NO_IPTABLES_RAW` is refused.
- The front network says `gateway_mode_ipv4=nat` explicitly, and the proxy closes every connection whose peer is not the gateway of that network or the lab network, so that the isolation does not lean on the firewall alone.
- Every container: no capabilities except those the image needs, `no-new-privileges`, memory, processors and process limits, a log limit, no restart, the DNS server set to an address that does not answer. Never privileged, never a bind mount, never the Docker socket.
- An image is used by digest only. A digest that does not match is refused.

## Scope

`list`, `fetch`, `start` (a lab of the catalog, or a folder with a compose file), `check`, `reset`, `remove`. Five labs: Juice Shop, DVWA (two containers), VAmPI, WebGoat, DVGA (amd64 only).

## Non goals

- Attack tools, solutions, scores, machines that are not containers, labs of its own.
- More than 2 GB and 3 processors of containers in all.
- Windows, Podman, rootless Docker, a remote engine.
- Opening a lab to the network.

## Updates

Installed and updated with the umpty installer or `uv tool`. It keeps small files per engine in the state directory (the images it pulled, and the list of what the engine had before the first lab). They are removed with the last lab. Nothing to migrate.

## Budgets

| Budget | Target | Measured by |
|---|---|---|
| `labwipe --version`, median of 50 runs | under 200 ms | `make prove`, on a worker of GitHub |
| Remove, one small lab | under 15 s | `make prove` |
| Containers of one project | at most 2 GB and 3 processors | `catalog.validate`, with a test |

Measured by `make prove` on a worker of GitHub (ubuntu-latest, Docker Engine 29.4.2, 2026-12-28): `--version` median 63 ms and 99th percentile 117 ms of 50 runs; `start` with the pull of the images and the tries on all 65,535 ports from three places, 26 s (VAmPI) to 49 s (DVWA); `remove` 1.8 s to 6.9 s; 589,848 tries for each start.

## Entry points

| Input | Defended against |
|---|---|
| Arguments | Parsed with argparse, no abbreviations. Lab names are looked up in the catalog; ids must be 8 hex digits. All text is written out through one function that shows control characters as `\x..` |
| Compose file (`--from`) | Read by `docker compose config`, never run. Variables are not interpolated and a value that uses one is refused. Anything not on the list of understood keys is refused by name, as are privileged, added capabilities, devices, host namespaces, host networks, bind mounts, the Docker socket, builds, env files, secrets, links, custom DNS. At most 5 services (384 MB and half a processor each); volumes are named, declared and not shared. Images by digest, or `--pin-tags` once |
| Answers of Docker | Inspect output is read through typed accessors; a missing field is a refusal, never a pass. Error lines are cut and written out |
| Answers of a probe | One JSON document that is parsed into a typed value. Anything else is "not proven" |
| Network from the lab | The lab is the attacker here: an image that tries to get out is part of the tests |
| State files | Per engine id, mode 0600, written to a temporary file and renamed. A damaged file stops the command with its name, it is not guessed |
| Raw compose file | Read before docker sees it: `include`, `extends`, a linked file or a file outside the folder are refused, because docker would read files and servers from them |
| Two labwipe at once | A lock on the state directory; the second says so |
| Killed at any step | Every object is labeled when it is created, an image pull is recorded before it starts, so the next `remove --all` finds everything |

## Deviations

- The proof against a real engine is `make prove` and the `prove` workflow, not part of `make check`: it needs Docker 28 and takes minutes. `make check` uses a stand in for the docker command for the logic and runs the probe and proxy scripts for real against local sockets. The proof is the only place that shows that an engine isolates a network.
- The proof of the network against a neighbour is `tests/prove/prove_neighbour.py`, in docker-in-docker on 28 and 29.
- A compose file is judged by its parsed keys, with a list of what is allowed (PyYAML builds the node graph only, never objects): include, extends, env files, build, secrets, configs and links are refused by name before docker reads anything. PyYAML is the one dependency.
- Python 3.15 only, so the two scripts that run in the helper image (Python 3.13) are tested for syntax with `ast.parse(feature_version=(3, 13))`.

## Done

- `labwipe start` for each lab of the catalog on this engine ends with exit 0 and the proof on all 65,535 ports from the three places (`make prove`).
- A lab on a network that is not isolated, and a lab published on all addresses, are stopped by the proof (`make prove`, both with the real engine).
- An application that tries to connect out every half second reached nothing in 3 rounds.
- After `remove --all` the list of containers, networks, volumes and images is the same as before, also after a kill at 7 different moments.
- Objects of somebody else with names and labels like ours are untouched.
- A compose file with each dangerous key is refused and leaves the engine as it was.
