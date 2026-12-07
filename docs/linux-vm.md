# Dedicated Linux test VM

Created with Lima 2.3.0 on Apple Silicon using Apple's Virtualization.framework:

- Name: `watchtower`
- Ubuntu 26.04.1 LTS, ARM64
- Kernel: `7.0.0-38-generic`; BTF available at `/sys/kernel/btf/vmlinux`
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
