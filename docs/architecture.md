# Architecture

Watchtower has two observation inputs: a mitmproxy traffic adapter and a process/socket
snapshot sensor. Both feed a bounded queue and a versioned event model.

```text
managed API traffic -> protocol recognition -> key fingerprint -> private validator
                                                      |                    |
socket metadata -------------------------------> correlated events <------+
                                                      |
                                                 sanitized JSONL
```

Application, endpoint, API protocol and requested model are independent fields.
A provider catalog improves labeling. The operator configures exact endpoints for protocol
inspection independently of that catalog. Other destinations are observed through metadata.
A model name is client input, not proof of the actual provider execution path.

The proxy forwards bytes unchanged, retaining at most 64 KiB of a request body prefix
for classification, and counting response bytes without persisting prompts or responses.
Oversized or encoded bodies produce partial observations. Header credentials still work.
HTTP/2 correlation uses mitmproxy flow IDs; no request is identified by TCP connection alone.

The observation writer and validator use independent bounded queues. The writer records
requests before asynchronous validation completes. A later `validation` event carries
the result for the same flow and fingerprint. Validation backlog can skip checks while
observations continue. Counters for both queues are reported at shutdown.

Only platform helpers need elevated access. macOS uses the signed mitmproxy Network
Extension; Linux Local Capture uses its eBPF redirector. Watchtower pins the mitmproxy
version because the native PID bridge uses its connection-handler internals.
A separate optional root sensor uses a root-controlled socket path and verifies the
client UID reported by the kernel on every connection.
The socket sensor polls: short connections can be missed, and ambiguous owners stay unknown.
It is not a complete event-driven kernel sensor.

The local inspection hook computes device-scoped HMAC fingerprints. Only fingerprints reach
the event queue and validator. Raw values are transiently present during forwarding and
inspection. Python cannot guarantee memory zeroization. The installation identity is private
local state. The agent serializes normalized metadata and leaves flow dumps disabled.

A request to a local gateway and its outgoing request are independent observations.
Watchtower does not invent causal edges from timing. Remote intermediary hops are outside
the endpoint's visibility. A localhost destination does not prove local model execution.

Later extensions: event-driven metadata sensors, optional Linux TLS probes, remote event
export, prompt/response analysis with explicit retention policy, and Windows capture.
