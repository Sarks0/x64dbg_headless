# x64dbg headless in a Windows VM container

For platforms that run everything in Docker on Linux. x64dbg needs the real Windows debug API, so the container runs a Windows VM (QEMU/KVM, [dockur/windows](https://github.com/dockur/windows)) and the VM runs `headless serve`. Other containers drive it over TCP with the protocol in `docs/developers/headless-serve.md` and the client in `clients/python`.

```
gateway container ──tcp:7700/7701, token──▶ x64dbg-vm container ─▶ Windows VM ─▶ headless serve (x64/x86) ─▶ run ─▶ sample
        (network "analysis": internal, no route out)
```

## Requirements

- A Linux host with KVM (`/dev/kvm`), Docker 26 or later. gVisor (`runsc`) cannot run it: use runc for this service.
- About 6 GB of RAM and 64 GB of disk for the VM.
- A Windows licence for the edition you install.
- A built x64dbg from this repository (`bin/x64`, `bin/x32`).

## First start

```sh
scripts/stage.sh /path/to/x64dbg_headless/bin      # copies the build into oem/, creates oem/token.txt (0600)
export X64DBG_VM_PASSWORD='...'                     # the Windows account's password
docker compose -f compose.yaml -f compose.provision.yaml up -d
```

The token stays in `oem/token.txt`; pass `--print-token` to `stage.sh` if you want it printed once.

The provision file gives the container internet access for the Windows download. To install offline, mount an ISO at `/custom.iso` (see `compose.yaml`) and start with `docker compose up -d` alone.

The install takes a while. Watch it at http://127.0.0.1:8006. At its end, `oem/install.bat` runs `oem/setup.ps1` inside Windows. That script:

- copies x64dbg to `C:\Tools\x64dbg`;
- stores the token in `C:\ProgramData\x64dbg-headless` (readable by SYSTEM and Administrators only);
- creates a standard user `x64dbg-sample` and runs every sample as that user, so the sample cannot read the token; a sample that requires administrator rights will not start;
- excludes the work directory from Defender;
- opens TCP 7700 (x64) and 7701 (x86) in the firewall;
- registers a logon task that runs `oem/start-serve.ps1`.

`start-serve.ps1` starts `x64\headless.exe serve` on TCP 7700 and `x32\headless.exe serve` on TCP 7701, both on the VM's own IPv4 address, with the token, `--allow-remote` and `--workdir C:\HeadlessWork`. It uses `--no-plugins`: a sandbox VM needs no plugin listeners. Both processes share the work directory; pick the port matching the sample architecture.

Then stop the stack and start it again without the provision file, so the VM has no route out:

```sh
docker compose -f compose.yaml -f compose.provision.yaml down
docker compose up -d
```

## Checking it

From a container attached to the external `analysis` network (defined by `compose.yaml`):

```python
from x64dbg_headless import Client
with Client.connect_tcp("x64dbg-vm", 7700, token=open("token.txt").read().strip()) as c:  # x64; use 7701 for x86
    print(c.ping())
    remote = c.upload("sample.exe")
    result = c.run(remote, timeout=120, hide=True, dump=True, analysis=True, trace_api="@common")
    print(result["exit_code"], result["report"]["result"])
    c.download_run(result, "out/")
```

`run` starts `headless run` in a child process on the VM, in a job object, and answers with the run report, the list of files it wrote, and the tail of its console output. One run at a time.

## Clean state per sample

Save the disk once the VM is installed and idle at the desktop. Then restore it between samples:

```sh
scripts/snapshot.sh save     # once
scripts/snapshot.sh reset    # between samples: stop, restore storage/, start
```

The restore copies `storage/` back from `golden/`, using `--reflink` where the file system supports it (btrfs, XFS). The VM boots again afterwards, so allow for the boot time. Faster resets (QEMU snapshots, or a qcow2 overlay per run) depend on the image's internals; see its documentation.

### Reset mode

`snapshot.sh reset` needs the Docker CLI on the host; it runs the copy as root in the pinned VM image so a normal host user does not need to own `storage/`. In reset mode the VM resets itself instead, so a client with no access to Docker (a gateway container, say) gets a clean VM for every session:

1. Stage with `scripts/stage.sh --power-off-on-exit /path/to/bin`. The logon task then runs `start-serve.ps1 -PowerOffOnExit`, which powers Windows off when either serve stops: after a client's `shutdown`, or when a sample kills serve. A serve pair that fails within 30 seconds of starting leaves the VM up, so a broken image does not loop.
2. Install and provision as above. Save `golden/` with `scripts/snapshot.sh save` while the work directory is still empty, before any client has used the VM: either snapshot before running the checking example above, or remove `C:\HeadlessWork\sample.exe` and `C:\HeadlessWork\runs` first. A client that leaves its own files in the work directory to check the reset would otherwise find them in every restored VM.
3. Start with `docker compose -f compose.yaml -f compose.reset.yaml up -d`.

At every container start, `scripts/restore-entry.sh` copies `golden/` into `storage/` and then runs the image's own entry point. When Windows powers off, QEMU exits, the container exits, and `restart: always` starts it again from the golden disk. A client ends a session with `shutdown` and reconnects once the VM has booted (a minute or more, plus the copy).

What reset mode does not cover: a sample that stops the VM from powering off keeps it running, dirty. A client should check for itself that the VM was reset, for example with a file it writes after connecting and expects to be gone the next time.

## What has been verified on a KVM host

The pinned image digest was validated on a local Docker/KVM host (December 2026):

- **Ports.** The image forwards ports 7700 and 7701 on the `analysis` network to the VM. An external gateway reached both the x64 and x86 serve instances.
- **Power-off and reset.** With `--power-off-on-exit`, a client `shutdown` stops serve, Windows powers off, QEMU exits, and the container restarts from the golden disk.
- **The `/oem` step and autologon.** The OEM setup ran, installed both serve binaries, and the logon task started both listeners.
- **Interactive and batch use.** An x64 sample completed an interactive breakpoint/continue/register/memory/disassembly session; an x86 sample stopped at its system breakpoint and disassembled.

Still not covered:

- A sample that stops the VM from powering off keeps it running, dirty. A client must check that the VM was reset before reusing it.
- Recheck `restore-entry.sh`'s `/usr/bin/tini -s /run/entry.sh` entry point whenever the pinned image digest changes.

## Security notes

- Anyone with the token can run code in the VM: `cmd` reaches every debugger command, and `run` starts programs. Keep the token in the gateway's secrets, and keep ports 7700 and 7701 on an internal network.
- The protocol is not encrypted. On the internal Docker network that is the same exposure as the gateway's own traffic to its sessions. Do not route ports 7700 and 7701 across a network you do not control.
- The web console (8006) is bound to the host's loopback.
