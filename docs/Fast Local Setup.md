# Fast Local Setup (macOS, Windows, Linux)

Praman's stack is locked (PostgreSQL, Neo4j, Temporal, Dependency-Track, labbank simulation). This guide
does not change the stack. It changes two things that make local runs slow:

1. **The container runtime.** Docker Desktop runs a general-purpose VM with slow file sharing. Each OS has
   a lighter runtime that speaks the same `docker` / `docker compose` CLI, so every `make` target works unchanged.
2. **How much of the stack starts.** Dependency-Track (Hyades) is 8 Java/native services plus a Redpanda
   broker and takes 3-4 GB RAM. Discovery (Phases 1-3) does not need it. `make up-fast` leaves it out.

## Pick a runtime

| OS | Use | Why it is faster than Docker Desktop |
|---|---|---|
| macOS (Apple Silicon or Intel) | **OrbStack** | Lightweight VM with fast file sharing and networking; starts in about 2 s; uses less idle RAM and CPU |
| Windows 10/11 | **Docker Engine inside WSL2 (Ubuntu)**, no Docker Desktop | Containers run directly in the WSL2 Linux kernel; with the repo on the Linux filesystem there is no slow Windows-to-Linux file bridge |
| Linux | **Docker Engine** (native) | No VM at all |

### macOS: OrbStack

```bash
brew install orbstack          # or download from orbstack.dev
open -a OrbStack               # first launch installs the docker CLI + compose plugin
# Quit Docker Desktop if it is installed, so the two do not fight over the docker context.
docker context use orbstack
```

In OrbStack's settings, give it at least 6 GB of memory for `make up-fast`, or 10 GB for the full `make up`.

### Windows: WSL2 + Docker Engine

Run in **PowerShell as Administrator** (once):

```powershell
wsl --install -d Ubuntu-24.04
```

Optionally cap WSL's memory in `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=10GB
processors=4
```

Then, **inside the Ubuntu terminal**:

```bash
# Docker Engine (official convenience script) + compose plugin
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER" && newgrp docker

# Tooling the Makefile needs
sudo apt-get install -y make git
curl -LsSf https://astral.sh/uv/install.sh | sh

# IMPORTANT: clone into the Linux home directory, NOT /mnt/c/...
# Files under /mnt/c go through a slow bridge and make builds and tests several times slower.
cd ~ && git clone https://github.com/sereenat7/praman.git && cd praman
```

Open the repo from Windows with VS Code's **WSL** extension (`code .` inside Ubuntu). The web UIs
(`make urls`) open in a normal Windows browser at `127.0.0.1` because WSL2 forwards localhost.

If Docker Desktop is also installed, either uninstall it or turn off *Settings → Resources → WSL integration*
for this distro, so `docker` points to the engine inside Ubuntu.

### Linux

Install Docker Engine and the compose plugin from your distribution or `get.docker.com`, then add
yourself to the `docker` group.

## Run it

From the repo root (macOS terminal, WSL Ubuntu terminal, or Linux shell):

```bash
make setup         # once: creates infra/.env, installs backend deps
make up-fast       # 12 containers: Postgres, Neo4j, Temporal(+UI), labbank sim, mock OIDC, webhook sink
make verify-fast   # lint + unit + integration (minus the Dependency-Track check) + sim probes
```

| Command | Starts | Use when |
|---|---|---|
| `make up-fast` | Core + simulation, **no Dependency-Track** | Phases 1-3 work: discovery, fingerprinting, API inventory, policy gate |
| `make up` | Everything (22 containers) | Phase 4+ vulnerability work, or the full `make verify` |

You can switch at any time: running `make up` after `make up-fast` adds the missing services, and data stays in the same volumes.

Phase 3 discovery works the same on both profiles:

```bash
make scanner-build && make worker-up && make discover-lab
```

## Without a live stack

Static checks and the 366 unit tests need no containers at all, on any OS:

```bash
make lint && make test
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `docker: command not found` | The runtime is not running (open OrbStack), or on Windows you are in PowerShell instead of the Ubuntu terminal |
| `Cannot connect to the Docker daemon` (WSL) | `sudo service docker start`, or enable systemd in `/etc/wsl.conf` (`[boot]` then `systemd=true`) and run `wsl --shutdown` |
| Port 5432 already in use | Set `POSTGRES_HOST_PORT=5433` in `infra/.env` |
| Very slow builds on Windows | The repo is under `/mnt/c`; clone it again into `~` inside WSL |
| `make: /Volumes/External: No such file` (macOS) | Already fixed in the Makefile (quoted `"$(MAKE)"`); pull `main` |
