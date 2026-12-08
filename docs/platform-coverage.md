# Platform coverage

Only a successful probe is evidence of platform coverage. Explicit proxy tests do not
prove transparent system capture.

| Capability | macOS | Linux |
| --- | --- | --- |
| Explicit HTTP/HTTPS proxy | Passed on Apple Silicon | Passed on Ubuntu ARM64 and x86_64 |
| HTTP/2 multiplexing | 200 simulated requests passed | 2,000 requests in native mode on ARM64 and x86_64 |
| SSE passthrough and stream cancellation | Passed in explicit mode | Passed in both modes |
| Native Local Capture and client PID | macOS extension awaiting activation | Passed on Ubuntu 26.04 ARM64 and x86_64 |
| IPv4 loopback | Passed in explicit mode | Passed in both modes |
| IPv6 loopback | Passed in explicit mode | Passed in both modes on ARM64 and x86_64 with the bundled helper |
| Direct request after native capture stops | Pending OS probe | Passed on ARM64 and x86_64 |
| Socket discovery as regular user | Access denied on development Mac | Same-user PID verified |
| Root metadata sensor | Pending privileged probe | Allowed and denied client UIDs and SIGTERM cleanup verified on x86_64 |
| All-destination AI API recognition | Passed in explicit mode | Passed in explicit and native modes on ARM64 and x86_64 |
| All-process discovery with empty endpoint list | Pending native probe | Python and curl child processes verified in the dedicated ARM64 VM |
| Local listener created in a captured process after startup | Passed in explicit mode | Passed on ARM64 and x86_64 in native mode with the bundled helper |
| First request immediately after `capture_ready` | Passed in explicit mode | Passed without warmup in repeated restart tests on ARM64 and x86_64 |
| Localhost IPv6/IPv4 fallback | Native probe pending | Python and curl HTTP/HTTPS fallback verified in both directions on ARM64 and x86_64 |

Run `uv run pytest -q` for unit and real explicit-proxy tests.
Run `sh scripts/check-linux.sh` for tests in a Linux container.
Run `sh scripts/probe-local.sh` on each actual target OS to redirect only the test PID.
See [Linux VM setup](linux-vm.md) for the actual test environment and rerun commands.

On the x86_64 stand, selecting classic sudo for the test process allowed native
capture to start. The earlier BTF warning occurred alongside a startup failure
caused by sudo-rs output. The same build passed its native tests with classic sudo.

The bundled Linux helper fixes the original late-listener 502 and IPv6 loopback
timeout. TCP redirection now starts at connect, leaving listener sockets unbound
to the tunnel. A private IPv6 alias handles Linux's rejection of `::1` packets on
TUN and is restored before inspection and in `getpeername()`. The initial process
selector is installed before helper readiness. Lifecycle tests send their first
request without a warmup. See [native helper source and rebuild instructions](../native/README.md).

Loopback TCP destinations are checked against the kernel's listening sockets at
connect time, in the connecting socket's network namespace. Absent listeners retain
the kernel's connection refusal, allowing the client's own address fallback. Exact,
wildcard and dual-stack listeners remain captured. Tests cover Python/curl,
HTTP/HTTPS, IPv4-only and IPv6-only services, literal-address refusal, and listener
activation/closure without restarting capture. No HTTP request is replayed to
another address. Remote destination reachability is not covered by this local
listener check.

Linux container tests exercise Linux userspace and actual sockets. They do not prove
host-wide eBPF capture: a Docker Desktop container has a separate network namespace.
The documented mitmproxy Local Capture baseline is Linux kernel 6.8+; bridged container
capture requires a separate deployment design. On macOS, workloads inside a Linux VM
need an agent in that VM to obtain their actual process identities.

HTTPS needs client trust in the capture CA. Private trust stores, pinning and unsupported
TLS clients may prevent inspection. Do not silently downgrade an inspection failure to
an approved connection. Configure `ignore_hosts` for deliberate TLS passthrough; discovery
then depends on the metadata sensor.

HTTP/3, WebSocket/gRPC payload recognition, in-process inference, arbitrary encrypted
protocols and Windows are not claimed as supported by this MVP.
