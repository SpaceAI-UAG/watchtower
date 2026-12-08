# Credential validator contract, version 2

Watchtower sends fingerprints of credentials observed within the configured inspection scope.
In `all` scope, credential extraction requires a supported AI path and JSON structure.
The validator checks those fingerprints against an approved registry. Provider validity
can be reported when independently known.

Transport: one JSON request and response, each newline-terminated, per Unix socket connection.
The socket must be owned by the agent user or root and have no group/world permissions.
Use an owner-only parent directory. Enroll a known key with `watchtower fingerprint`
on the same installation. Store its fingerprint with the installation ID and the
relevant provider and policy context.

Request:

```json
{
  "schema_version": 2,
  "request_id": "uuid",
  "device_id": "installation-id",
  "endpoint_host": "gateway.example",
  "endpoint_port": 443,
  "endpoint_scheme": "https",
  "protocol": "openai",
  "operation": "responses",
  "process_uid": 501,
  "process_executable": "/path/to/client",
  "credential_kind": "bearer",
  "credential_fingerprint": "hmac-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

Response:

```json
{
  "request_id": "same uuid",
  "validity": "valid",
  "authorization": "denied",
  "reason": "not_registered_to_organization",
  "ttl_seconds": 30
}
```

Validity: `unverified | valid | invalid | error`.
Authorization: `unknown | allowed | denied`.
An expired organizational key may be invalid and still registered; these axes are independent.
A timeout, malformed reply, missing service or unknown credential never implies approval.

Maximum reply: 4096 bytes; default timeout: 1 second; TTL: 0–3600 seconds.
Caching is installation-local and bounded to 1024 entries; cache scope includes endpoint,
protocol, operation, UID and executable, as well as credential fingerprint.
The request schema accepts fingerprints only.
Concurrent first observations may generate duplicate validator calls; implement idempotently.

The built-in `mock-validator` always returns `unverified/unknown`. It tests integration,
not actual key validity. An external HTTPS validator can be added behind this local interface.

The JSONL `request` event records the observation first. A credential awaiting a result
has `validity=unverified`, `authorization=unknown`, and `reason=validation_pending`.
Read the later `validation` event with the same `flow_id` and credential fingerprint
for the final result. If the validation queue is full, the request remains recorded with
`reason=validation_queue_full`. Observation and validation drops are tracked separately.
