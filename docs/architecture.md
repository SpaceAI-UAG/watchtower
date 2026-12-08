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
A provider catalog improves labeling. In `inspection_scope = "all"`, the adapter
recognizes supported API formats on arbitrary HTTP destinations. The example configuration
uses this scope. Credential extraction follows successful path and JSON recognition.
Other requests retain metadata, with empty model and credential fields.
The `endpoints` scope limits inspection to exact destinations. Configurations that
omit the scope retain that behavior. TLS exemptions apply in both modes.
A model name is client input, not proof of the actual provider execution path.

The proxy forwards bytes unchanged, retaining a configured request prefix (64 KiB by
default) for classification. Default operation counts response bytes without persisting
prompts or responses. Optional SQLite raw storage separately captures bounded HTTP bodies,
headers, URLs and extracted API keys for recognized AI requests. It is explicitly enabled
with `database_enabled=true` and `store_raw=true`. Ordinary traffic stays metadata-only.
Oversized or encoded bodies produce partial observations in endpoint scope. In all-destination
scope they retain metadata and a capture issue, with credential extraction deferred until
the API format can be confirmed.
HTTP/2 correlation uses mitmproxy flow IDs; no request is identified by TCP connection alone.

The observation writer and validator use independent bounded queues. The writer records
requests before asynchronous validation completes. A later `validation` event carries
the result for the same flow and fingerprint. Validation backlog can skip checks while
observations continue. Counters for both queues are reported at shutdown.
The socket-snapshot producer awaits space in the observation queue, so a snapshot
larger than queue capacity is published without dropping its tail. This backpressure
applies to the background sampler. Live traffic hooks remain non-blocking and count
overflows when incoming traffic exceeds writer capacity.

Only platform helpers need elevated access. macOS uses the signed mitmproxy Network
Extension; Linux Local Capture uses its eBPF redirector. Watchtower pins the mitmproxy
version because the native PID bridge uses its connection-handler internals.
The bundled Linux helper binds outbound TCP at connect time, leaving newly created
listeners reachable. It translates IPv6 loopback through a private TUN alias and
restores the original address before inspection. Its initial process filter is
installed before readiness. See [the source patch and rebuild recipe](../native/README.md).
A separate optional root sensor uses a root-controlled socket path and verifies the
client UID reported by the kernel on every connection.
The socket sensor polls: short connections can be missed, and ambiguous owners stay unknown.
It is not a complete event-driven kernel sensor.

The local inspection hook computes device-scoped HMAC fingerprints. Only fingerprints reach
the public event schema and validator. Raw values are transiently present during forwarding
and inspection. Optional raw-storage jobs carry private bodies and credentials to SQLite;
these fields do not enter JSONL or validator IPC. The database atomically stores an event,
its HTTP message and credentials in one transaction on a worker thread. WAL supports readers
while capture runs. Database errors are counted independently of JSONL failures. Python
cannot guarantee memory zeroization. The installation identity is private local state.

A request to a local gateway and its outgoing request are independent observations.
Watchtower does not invent causal edges from timing. Remote intermediary hops are outside
the endpoint's visibility. A localhost destination does not prove local model execution.

Later extensions: event-driven metadata sensors, optional Linux TLS probes, remote event
export, prompt/response analysis UI, retention policies, and Windows capture.
