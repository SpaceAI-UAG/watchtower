# Platform coverage

Only a successful probe is evidence of platform coverage. Explicit proxy tests do not
prove transparent system capture.

| Capability | macOS | Linux |
| --- | --- | --- |
| Explicit HTTP/HTTPS proxy | Passed on Apple Silicon | Passed on Ubuntu ARM64 |
| HTTP/2 multiplexing | 200 simulated requests passed | 200 in explicit mode and 1,000 in native mode |
| SSE passthrough and stream cancellation | Passed in explicit mode | Passed in both modes |
| Native Local Capture and client PID | macOS extension awaiting activation | Passed in the Ubuntu 26.04 ARM64 VM |
| IPv4 loopback | Passed in explicit mode | Passed in both modes |
| IPv6 loopback | Passed in explicit mode | Passed in explicit mode. Native redirector timed out in the VM. |
| Direct request after native capture stops | Pending OS probe | Passed |
| Socket discovery as regular user | Access denied on development Mac | Same-user PID verified |
| Root metadata sensor | Pending privileged probe | Pending privileged probe |

Run `uv run pytest -q` for unit and real explicit-proxy tests.
Run `sh scripts/check-linux.sh` for tests in a Linux container.
Run `sh scripts/probe-local.sh` on each actual target OS to redirect only the test PID.
See [Linux VM setup](linux-vm.md) for the actual test environment and rerun commands.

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
