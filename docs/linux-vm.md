# Dedicated Linux test VM

Created with Lima 2.3.0 on Apple Silicon using Apple's Virtualization.framework:

- Name: `watchtower`
- Ubuntu 26.04.1 LTS, ARM64
- Kernel at the latest demo run: `7.0.0-48-generic`; BTF at `/sys/kernel/btf/vmlinux`
- 2 CPUs, 4 GiB RAM, 20 GiB sparse disk
- No host directory mounts; no SSH-agent forwarding
- SSH over normal TCP: `.ssh.overVsock=false`

Creation and connection:

```sh
limactl start --name=watchtower --vm-type=vz --cpus=2 --memory=4 \
  --disk=20 --mount-none --containerd=none --tty=false \
  --set '.ssh.overVsock=false' template:ubuntu-lts
limactl shell watchtower
limactl stop watchtower
```

## Live demonstration

On the Mac host, with Lima and uv installed, run:

```sh
make demo-vm
```

This starts or creates the dedicated `watchtower` Linux VM, builds the current checkout,
installs the frozen dependencies and services, and verifies four captured requests.
It enables raw SQLite storage and installs the generated capture CA **inside the guest**.
It copies selected project files without host mounts or local environment files. Repeating
the command updates the installation and preserves the database.

Open **http://127.0.0.1:8765** on the host. Lima forwards this loopback-only guest port.
Click **«Запустить показ»**: a new Python process sends four requests without a proxy
setting, using random fake Bearer keys over HTTP and HTTPS. For each transport, one key
is enrolled in the demo registry and one is absent. A separate Unix-socket validator
returns `allowed` or `denied`; the viewer labels these **«Наш» / «Не наш»** and displays
the captured PID, key, HMAC, prompt and response from SQLite.
Watchtower captures observations and relays fingerprints; authorization decisions belong
to the external validator. The demo validator runs in its own process and systemd service.

The demo registry `/var/lib/watchtower/demo-approved.json` stores installation-scoped
fingerprints only. It is a test fixture populated by the smoke client, not an organization
key registry. Provider validity stays `unverified`; no real AI provider is contacted.
Denied requests still return 200: Watchtower observes and reports rather than blocking.
The viewer shows only records with synthetic model and key prefixes, up to 30 requests.

Enter the guest and show processes:

```sh
limactl shell watchtower
ps -eo pid,ppid,user,comm,args --forest
sudo systemctl status watchtower watchtower-sensor watchtower-demo-validator watchtower-demo --no-pager
sudo journalctl -u watchtower -f
```

The long-lived processes are the unprivileged Watchtower agent, privileged redirector,
root metadata sensor, demo validator and viewer. The request client is short-lived;
its PID remains recorded in SQLite after it exits.

All four services start automatically on guest boot. To pause and resume from the host:

```sh
limactl stop watchtower
limactl start watchtower
```

Before native integration tests, stop `watchtower-demo`, `watchtower` and
`watchtower-demo-validator` inside the guest to avoid overlapping system captures.
Restart them after testing. Test commands below run the source checkout, independently
of the installed demo wheel.

## Development tests

The guest uses its system Python 3.14; macOS development uses Python 3.12.
The code supports both. Dependencies are resolved from the same frozen uv.lock.

Ubuntu 26.04 ships sudo-rs. Its `--preserve-env` warning is interpreted as a startup
error by mitmproxy's redirector launcher. In this disposable VM, selected the already
installed classic sudo:

```sh
limactl shell watchtower sudo update-alternatives --set sudo /usr/bin/sudo.ws
# To restore the original automatic selection:
limactl shell watchtower sudo update-alternatives --auto sudo
```

This changes only the test guest, not macOS.

`sh scripts/check-vm.sh` copies source files and runs ordinary tests.
`sh scripts/probe-linux-vm.sh` runs direct-client eBPF capture tests. Fake keys and
disposable local TLS servers are used exclusively; no paid AI provider is contacted.

The Linux redirector in mitmproxy-rs 0.12.16 does not populate PID metadata.
Watchtower refreshes socket ownership at connection acceptance; unresolved or ambiguous
ownership remains unknown. The native integration test checks the actual client PID.

If VM downloads are unreliable, transfer a SHA256-verified uv Linux wheel from the host
and install its binary into the guest's `~/.local/bin`. The bootstrap script normally
downloads and verifies that wheel from PyPI itself.

The local Docker Desktop Linux kernel has a known crypto-library SIGILL issue on this
machine. The separate Ubuntu VM avoids it; Docker results are not used as passing evidence.
