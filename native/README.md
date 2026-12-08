# Linux capture helper

Watchtower bundles static x86_64 and ARM64 builds of the MIT-licensed
`mitmproxy-linux` 0.12.16 redirector. The Python/native transport remains the
version pinned by `mitmproxy==12.3.1`. No Rust compiler is needed to install or run
Watchtower. Other Linux CPU architectures fail explicitly in local mode.

`mitmproxy-linux.patch` changes these behaviors upstream:

- Bind selected outbound TCP connections at `connect4`/`connect6`, instead of
  binding every TCP socket at creation. New local TCP listeners stay reachable.
  The existing UDP socket-create behavior is unchanged.
- Map IPv6 loopback TCP connections to a random private IPv6 alias inside the
  kernel/TUN boundary. Restore `::1` and the TCP checksum before proxy inspection,
  reverse the translation for replies, and restore `getpeername()` results. Linux
  rejects packets sourced from `::1` when received on a non-loopback interface.
- Before redirecting loopback TCP, query the kernel's listening sockets in the
  connecting socket's network namespace. An address with no listener stays on
  the normal kernel path and returns connection refusal. Python/curl can then
  try the next localhost address. Active exact-address, wildcard and dual-stack
  listeners remain captured. Lookup runs at each connect, without a port cache.
- Install the initial process selector before reporting readiness. The selector
  includes Watchtower's own PID exclusion. Subsequent updates use upstream IPC.

Linux local selectors allow at most 19 rules, reserving the native map's final
slot for the agent's PID exclusion. Oversized selectors fail before capture starts.

The listener check uses
[`bpf_sk_lookup_tcp`](https://docs.ebpf.io/linux/helper-function/bpf_sk_lookup_tcp/)
and releases every returned socket reference. IPv4 and IPv6 hook implementations
are specialized separately, using 32-bit context reads required by the verifier.
It preserves the original destination and does not retry application requests.

## Rebuild on Linux

The source archive SHA256 and URL are fixed in the build script. `Cargo.lock`
pins the dependency graph. `build-info.json` records source, patch, lockfile, and
artifact hashes. `LICENSE.mitmproxy` and `THIRD_PARTY_NOTICES` accompany the wheel.

Install a C compiler, `patch`, Rust/rustup, and these tested tools:

```sh
rustup toolchain install nightly-2026-12-06 --profile minimal --component rust-src \
  --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
uv tool install cargo-zigbuild==0.24.1 --with ziglang==0.17.1
```

Place `bpf-linker` 0.13.0 on `PATH`. The official x86_64 musl release archive has
SHA256 `0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410`.
Then run from the repository root:

```sh
python3 scripts/build-linux-redirector.py
# Or rebuild one CPU architecture, preserving the other artifact:
python3 scripts/build-linux-redirector.py --architecture aarch64
uv build
```

The script verifies the archive, applies the patch, builds with `--locked`, checks
ELF architecture, and updates the artifact hashes and license notices. Build
outputs are cached in ignored `.native-build/`. Build paths and compiler versions
can affect binary hashes. Review regenerated artifacts together with the patch.

Run the packet translation unit tests inside the generated source directory:

```sh
cargo test --locked -p mitmproxy-linux --bin mitmproxy-linux-redirector -- --skip bpf_load
```

The repository's `tests/integration/` exercises the installed helper through the
normal CLI. Use `WATCHTOWER_CAPTURE_MODE=local uv run pytest -q tests/integration`
on a disposable Linux host with sudo access. These tests use synthetic requests
and fake credentials. No provider API keys are required.
