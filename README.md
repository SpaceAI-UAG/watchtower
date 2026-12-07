# Watchtower

Watchtower observes AI API traffic on a managed endpoint, identifies the application,
endpoint, protocol and requested model, and sends key fingerprints to a separate validator.

Clients and destinations are open-ended: agents, IDEs, scripts, direct providers,
OpenRouter and other gateways, custom base URLs, and local HTTP model servers.
The initial protocol adapters cover OpenAI-compatible Chat Completions, Responses and
Embeddings, Anthropic Messages, Gemini generation, and Ollama chat/generate/embed.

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
Set `inspection_endpoints` to exact managed destinations in `host:port` format.
For example, use `inspection_endpoints = ["example.com:443"]` to inspect HTTPS to the
test host. After the agent has generated its CA:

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
project does not install it in system trust stores automatically. Some runtimes use
separate CA bundles, and pinning can prevent inspection.

TLS outside `inspection_endpoints` uses passthrough. The metadata sensor can still observe
those connections. Use `ignore_hosts` to exempt additional destinations. See the platform
matrix for the tested capture paths and limits.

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

IPC and JSONL events carry installation-scoped HMAC fingerprints. Raw keys stay in the
proxied request and transient inspection memory. Watchtower does not persist full URLs,
headers, prompts or response bodies.

```sh
uv run watchtower --config watchtower.example.toml events --limit 20
```

Events correlate requests and responses with `flow_id`; `connection_id` is separate.
Requests are written immediately. A separate `validation` event carries the validator
result with the same `flow_id` and credential fingerprint.
Recognition and visibility are independent: unknown, partial or failed capture never
means the connection is authorized.

## Development and deployment

Configuration lives in [watchtower.example.toml](watchtower.example.toml).
Architecture and boundaries: [docs/architecture.md](docs/architecture.md).
Foreground operation is the default. [Service templates](deploy/) show launchd and
systemd setup; edit absolute paths and user names before installing them.

The MVP observes and reports. Prompt/response analysis, central fleet management,
event-driven discovery, complete container coverage and Windows are follow-up work.
Local APIs without a network connection (in-process inference) are outside network capture.
