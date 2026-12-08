# Service templates

These are templates, not automatically installed services. Replace absolute paths and users.
Copy watchtower.example.toml to a private deployment configuration and initialize its state.

First verify foreground Local Capture, CA trust for the actual applications, validator IPC,
and process discovery. A background service cannot answer an interactive privilege prompt.

On macOS, use a per-user LaunchAgent after approving the signed Network Extension.
Keep the metadata sensor as a separately configured privileged service if needed.

On Linux, preconfigure the capture helper for the dedicated deployment identity.
Do not run the entire Python proxy as root merely to make process discovery available.

Stop the service before changing capture settings. Stop foreground runs with Ctrl-C.
Normal shutdown lets mitmproxy remove its interception selection. Service removal does not
remove a CA installed manually; remove that specific CA separately if decommissioning.

## SQLite test stand

`watchtower-stand.toml` enables all-destination Linux capture and plaintext raw storage
for this test deployment. The main agent runs as `watchtower`, with a separate root
metadata sensor. Only the root-owned static capture helper and the launcher's empty
echo command are allowed through sudo. The script uses classic sudo for the helper
without changing the system's sudo alternative.

Build and export locked runtime dependencies on the development machine:

```sh
uv build
uv export --frozen --no-dev --no-emit-project --no-hashes -o /tmp/watchtower-requirements.txt
```

Copy the wheel, dependency export, `scripts/` and `deploy/` to the Ubuntu/Debian stand.
Run as root, setting `UV_BIN` if uv is not on PATH:

```sh
UV_BIN=/path/to/uv sh scripts/deploy-stand.sh \
  dist/watchtower_agent-0.1.0-py3-none-any.whl /tmp/watchtower-requirements.txt
/opt/watchtower/venv/bin/python /opt/watchtower/scripts/smoke-stand.py
```

The script installs SQLite CLI and the locked agent wheel, enables the two systemd
services, and installs the stand's capture CA into its system trust store. The agent
uses the system CA bundle for upstream verification. Applications using private
trust stores still need their own CA configuration.

Deployment locations:

- Agent and virtual environment: `/opt/watchtower/venv`.
- Repeatable HTTP/HTTPS demo: `/opt/watchtower/scripts/smoke-stand.py`.
- Configuration: `/etc/watchtower/watchtower.toml`.
- SQLite: `/var/lib/watchtower/watchtower.sqlite3`.
- Sanitized JSONL: `/var/lib/watchtower/events.jsonl`.
- Services: `watchtower.service` and `watchtower-sensor.service`.
- Capture CA: `/usr/local/share/ca-certificates/watchtower-test-stand.crt`.

The state directory is owned by `watchtower`, mode 0700. Database and WAL files are
mode 0600. Query as the same service user, so SQLite sidecars keep that ownership:

```sh
sudo -u watchtower sqlite3 /var/lib/watchtower/watchtower.sqlite3
```

```sql
SELECT timestamp, endpoint_host, model, pid
FROM events WHERE event_type='request' ORDER BY timestamp DESC LIMIT 20;

SELECT e.timestamp, e.model, c.kind, c.secret
FROM credentials c JOIN events e USING(event_id)
ORDER BY e.timestamp DESC LIMIT 20;

SELECT direction, CAST(body AS TEXT), body_bytes, body_truncated, complete
FROM http_messages WHERE flow_id='FLOW_ID';
```

The smoke test creates disposable loopback HTTP/HTTPS AI servers, sends only fake keys
and synthetic text, and verifies keys, prompts and responses through SQL. Test rows
remain in the database. Restarting or updating the agent preserves existing state.
Raw storage does not add a remote database port or a network ingestion service.
