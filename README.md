# Watchtower

Watchtower observes AI API traffic on a managed endpoint, identifies the application,
endpoint, protocol and requested model, and sends key fingerprints to a separate validator.

Clients and destinations are open-ended: agents, IDEs, scripts, direct providers,
OpenRouter and other gateways, custom base URLs, and local HTTP model servers.
The initial protocol adapters cover OpenAI-compatible Chat Completions, Responses and
Embeddings, Anthropic Messages, Gemini generation, and Ollama chat/generate/embed.

## How capture works

System capture redirects connections to a local mitmproxy instance. Watchtower's
Python adapter then classifies HTTP requests at the application layer (L7).

| Component | Role |
| --- | --- |
| Linux Local Capture | A privileged eBPF helper redirects connections from selected processes. |
| macOS Local Capture | The signed mitmproxy Network Extension redirects application traffic after OS activation. |
| Explicit proxy | Applications send requests through the configured local proxy address. |
| HTTP adapter | mitmproxy handles HTTP and TLS, then Watchtower examines API paths, headers and bounded JSON bodies. |
| Process sensor | Socket ownership and native process metadata attribute connections to a PID, UID and executable. |

```text
application -> system redirector or explicit proxy -> mitmproxy -> API recognition
                                                                    |
                                            request event <- key HMAC -> validator
```

HTTPS inspection requires the application's trust in the generated Watchtower CA.
Process selection, destination scope and API recognition each determine observation coverage.

## Install and test

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --frozen
uv run pytest -q
uv run ruff check src tests
uv run ruff format --check src tests
```

The tests use disposable local HTTP/HTTPS servers and fake credentials, not provider accounts.
See the [QA test scenarios](docs/test-scenarios.md) for steps and expected results.
See [platform coverage](docs/platform-coverage.md) for what has actually been verified.

## Run locally

```sh
uv run watchtower --config watchtower.example.toml init
uv run watchtower --config watchtower.example.toml doctor --json
uv run watchtower --config watchtower.example.toml run --mode explicit
```

Explicit mode listens on `127.0.0.1:8080`. Configure a test client to use that proxy.
The example configuration uses `inspection_scope = "all"` to recognize supported AI
APIs on every reachable HTTP destination. After the agent has generated its CA:

```sh
curl --proxy http://127.0.0.1:8080 \
  --cacert .watchtower/mitmproxy/mitmproxy-ca-cert.pem \
  https://example.com/
```

For system capture without per-client proxy configuration:

```sh
uv run watchtower --config watchtower.example.toml run --mode local
# Restrict a diagnostic probe to a process ID or name:
uv run watchtower --config watchtower.example.toml run --mode local --selector 12345
```

macOS Local Capture uses mitmproxy's signed Network Extension; OS authorization may be
required. Linux Local Capture uses its privileged eBPF helper and needs a supported
kernel (documented baseline: 6.8+). HTTPS clients must trust the generated CA; this
foreground CLI leaves system trust unchanged. The explicit test-stand deployment
script installs its CA into the stand's system trust store. Some runtimes use
separate CA bundles, and pinning can prevent inspection.

Use `ignore_hosts` to exempt destinations from TLS inspection. In `endpoints` scope,
TLS outside `inspection_endpoints` also uses passthrough. The metadata sensor can observe
those connections within its polling and permission limits.

## Process selection and destination scope

### Observing every application

In `local` mode, leaving both `--selector` and `capture_selector` unset selects all
processes, with the agent's own process excluded. This includes new clients and scripts
using supported network paths. Application names are optional capture filters.

Restrict a diagnostic run by PID with the command above, or supply comma-separated
process names.

```sh
uv run watchtower --config watchtower.example.toml run --mode local \
  --selector "claude,codex,goose"
```

For a persistent filter, set `capture_selector = "claude,codex,goose"` in the TOML
configuration. A nonempty `--selector` overrides that value. Remove the configuration
entry and omit the CLI argument to restore selection of all processes. Explicit mode
observes applications that actually use the proxy.

### Discovering AI APIs on every destination

Select `all` scope to inspect available HTTP traffic independently of destination
hostnames and the provider catalog. The bundled example enables this mode.

```toml
inspection_scope = "all"
inspection_endpoints = []
```

Together with selection of all processes, this discovers supported AI API formats
from new applications, custom gateways and local model servers. AI requests produce
observations containing the process, destination, protocol, model and credential HMAC.
Local APIs can be recognized without credentials.

Other requests produce metadata observations with process and destination, response
status and byte counts. Their model fields are empty and credentials are left
unobserved. API keys are extracted only after the method, path and JSON structure
confirm a supported AI request. Request bodies are examined within the configured
memory limit. Oversized or encoded bodies remain unconfirmed and produce metadata
with a capture issue.

### Limiting inspection to exact destinations

Select `endpoints` scope to inspect an explicit list of managed `host:port` destinations.

```toml
inspection_scope = "endpoints"
inspection_endpoints = [
  "openrouter.ai:443",
  "inference.company.example:443",
  "127.0.0.1:11434",
]
```

Configurations that omit `inspection_scope` retain the previous `endpoints` behavior.
An empty endpoint list in that mode leaves content inspection disabled. In `all` mode,
`inspection_endpoints` does not restrict destination selection. `ignore_hosts` applies
to TLS inspection in both modes. HTTPS trust, pinning, unsupported transports and
custom API formats still affect visibility.

On Linux ARM64 and x86_64, Watchtower bundles a patched native redirector. It selects
outgoing TCP connections at connect time, so servers started in captured processes
remain reachable. IPv6 loopback is translated inside the TUN boundary and reported as
`::1`. The initial process filter is installed before `capture_ready`, including the
agent's own PID exclusion. No warmup request is required. The source patch, dependency
lockfile and rebuild instructions are in [native/](native/README.md).
For `localhost`, addresses without a listening TCP socket retain the kernel's
normal connection refusal. Clients can fall back between IPv6 and IPv4 while
connections to the listening service remain captured. Numeric addresses keep
their original meaning.
Platform-specific results and remaining gaps are recorded in the
[platform coverage matrix](docs/platform-coverage.md).

## How AI requests are recognized

For an inspected request, Watchtower checks the HTTP method, API path and JSON
structure. The current rules recognize POST requests with the following fields.

| API | Example path | JSON fields used for recognition |
| --- | --- | --- |
| OpenAI-compatible Chat Completions | `/v1/chat/completions` | String `model` and array `messages` |
| OpenAI-compatible Responses | `/v1/responses` | String `model` and string or array `input` |
| OpenAI-compatible Embeddings | `/v1/embeddings` | String `model` and string or array `input` |
| Anthropic Messages | `/v1/messages` | String `model` and array `messages` |
| Gemini generation and streaming | `/v1beta/models/gemini:generateContent` | Array `contents`, with the model taken from the path |
| Ollama chat, generate and embed | `/api/chat`, `/api/generate`, `/api/embed` | String `model`, plus `messages`, `prompt` or `input` for the corresponding operation |

OpenAI-compatible and Anthropic rules also accept path prefixes such as
`/api/v1/chat/completions`. Recognition works on custom hosts within the selected scope. Provider
labels, requested models and API protocols are recorded separately. For example, an
OpenRouter request for `xai/grok` can have provider `openrouter`, protocol `openai`
and model `xai/grok`. Local APIs can be recognized without a key.

`ai_classification` is `recognized` when path and body match, `suspected` when a known
API path or provider supplies partial evidence, and `unknown` when evidence is
insufficient. Custom API formats may be missed, and ordinary services with matching
paths and JSON shapes can produce false positives. Request inspection retains a
bounded body prefix, with a default limit of 64 KiB. In `endpoints` scope, oversized
or encoded requests can produce partial credential observations based on a matching
API path. In `all` scope, credential observations require a confirmed JSON structure.

Credential observations are compared with organization policy by the separate
validator. Classification describes the API shape. Authorization is recorded
independently in the validation result.

## Process discovery and permissions

Socket discovery polls local inet sockets and can miss short-lived connections.
On macOS this usually requires a privileged helper; the proxy itself stays unprivileged.

Initialize state as your regular user. Run the privileged sensor from a root-owned
installation. Create a dedicated root-owned directory for its socket.

```sh
sudo install -d -o root -m 0711 /var/run/watchtower
sudo /opt/watchtower/.venv/bin/watchtower sensor \
  --socket /var/run/watchtower/sensor.sock --client-uid "$(id -u)"
```

Set `sensor_socket` to that absolute path in your TOML configuration. A privileged
sensor requires a root-controlled path. Its socket is mode 0600, owned by the configured
client UID, and the sensor checks the UID of each connection. An unprivileged sensor
serves its own UID from a private directory. The sensor exposes process and socket metadata.
Native redirector PID attribution is preferred when available; ambiguous ownership stays unknown.

## Credential validation

Set `validator_socket` to your validator's private Unix socket. A test-only server is available:

```sh
uv run watchtower mock-validator --socket "$PWD/.watchtower/validator.sock"
```

The mock always returns unverified. Implement the [validator contract](docs/validator-contract.md)
to compare observations against a key registry and apply organization policy. The registry
can use independently obtained validity information. Generate a fingerprint for a key you
manage with `uv run watchtower --config watchtower.example.toml fingerprint`, which reads
the key from an interactive prompt with echo disabled.

IPC and JSONL events carry installation-scoped HMAC fingerprints. With the default
configuration, raw keys remain in the forwarded request and transient inspection
memory. Optional SQLite raw storage is configured separately below.

```sh
uv run watchtower --config watchtower.example.toml events --limit 20
```

Events correlate requests and responses with `flow_id`; `connection_id` is separate.
Requests are written immediately. A separate `validation` event carries the validator
result with the same `flow_id` and credential fingerprint.
Recognition and visibility are independent: unknown, partial or failed capture never
means the connection is authorized.

## Local database and test-stand raw storage

SQLite is optional and needs no database server. Enable it in the agent configuration:

```toml
database_enabled = true
store_raw = true
raw_body_limit = 1048576
```

The file is `<state_dir>/watchtower.sqlite3`, using WAL transactions and owner-only
permissions. `database_enabled` alone saves sanitized events. `store_raw` additionally
saves plaintext API keys, URLs, headers, prompts and responses for recognized AI requests.
It requires the database and is disabled by default. Ordinary HTTP traffic remains
metadata-only. JSONL and validator IPC continue to contain HMAC fingerprints.

Tables are `events`, `http_messages` and `credentials`, joined by `event_id` and `flow_id`.
Bodies are BLOBs, preserving JSON, SSE and non-UTF8 bytes. `body_bytes` is the observed
size, `body_truncated` marks a stored prefix, and `complete=0` marks an interrupted
response. Each body is limited to 1 MiB by default; active raw buffers share a 16 MiB
budget. Bytes forwarded to applications are unchanged. SQLite writes run on worker
threads; database failures are counted while JSONL recording continues.

On the deployed Linux test stand, the database is
`/var/lib/watchtower/watchtower.sqlite3`. The agent runs as `watchtower` through
`watchtower.service`, with automatic startup. Open its SQL console on the stand:

```sh
sudo -u watchtower sqlite3 /var/lib/watchtower/watchtower.sqlite3
```

See [test-stand deployment](deploy/README.md#sqlite-test-stand) for the actual service
configuration, SQL queries and installation commands.

### Demo on the Linux test stand

For an interactive demonstration in a local Linux VM on Mac, run `make demo-vm`, then
open **http://127.0.0.1:8765**. Each button press sends four HTTP/HTTPS requests from a
new client with random fake API keys. A separate demo validator compares their HMACs
with its registry; the viewer shows **«Наш» / «Не наш»**, PID, plaintext test key,
prompt and response read from SQLite. Provider validity remains unverified. The demo
uses only local synthetic AI servers and monitors rather than blocks requests.
Enter the guest with `limactl shell watchtower`; show processes with
`ps -eo pid,ppid,user,comm,args --forest`. See the [Linux VM guide](docs/linux-vm.md#live-demonstration)
for startup, services, test isolation and the demo registry's limits.

Run these commands as root on the deployed stand. The smoke script creates disposable
HTTP/HTTPS AI servers, sends fake keys and synthetic prompts, and verifies the stored
keys, prompts and responses through SQL. It leaves the test rows available for showing.

```sh
systemctl is-active watchtower.service watchtower-sensor.service
/opt/watchtower/venv/bin/python /opt/watchtower/scripts/smoke-stand.py
sudo -u watchtower sqlite3 -header -column /var/lib/watchtower/watchtower.sqlite3 \
  "SELECT timestamp, endpoint_host, model, pid FROM events
   WHERE event_type='request' AND model LIKE 'stand-db-smoke-%'
   ORDER BY timestamp DESC LIMIT 4;"
```

Expected results: both services are `active`, HTTP and HTTPS return 200, the smoke
script confirms private SQLite records and sanitized JSONL, and SQL lists the models
with client PIDs. Linux system capture is verified on ARM64 and x86_64. macOS explicit
proxy is tested; native macOS capture still needs an OS-level probe. Windows and
automated prompt/response analysis are follow-up work. See the
[coverage matrix](docs/platform-coverage.md) and [test results](docs/test-scenarios.md).

## Development and deployment

Configuration lives in [watchtower.example.toml](watchtower.example.toml).
Architecture and boundaries: [docs/architecture.md](docs/architecture.md).
Foreground operation is the default. [Service templates](deploy/) show launchd and
systemd setup; edit absolute paths and user names before installing them.

The MVP observes and reports. Prompt/response analysis, central fleet management,
event-driven discovery, complete container coverage and Windows are follow-up work.
Local APIs without a network connection (in-process inference) are outside network capture.
