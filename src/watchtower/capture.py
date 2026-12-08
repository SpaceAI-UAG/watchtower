"""mitmproxy adapter. Body prefixes are bounded; forwarded bytes are unchanged."""

import asyncio
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from mitmproxy import ctx, http

from watchtower.credentials import extract
from watchtower.engine import Engine
from watchtower.models import Endpoint, ProcessInfo
from watchtower.platforms import process_info
from watchtower.protocols import endpoint, recognize


@dataclass
class CaptureState:
    target: Endpoint
    prefix: bytearray = field(default_factory=bytearray, repr=False)
    request_bytes: int = 0
    response_bytes: int = 0
    process: ProcessInfo = field(default_factory=ProcessInfo)
    ai_recognized: bool = False


class Capture:
    name = "watchtower"

    def __init__(self, engine: Engine):
        self.engine = engine
        self.states: dict[str, CaptureState] = {}
        self.max_flows = 2048

    def running(self):
        print("watchtower: capture_ready", file=sys.stderr, flush=True)
        self.engine.submit(self.engine.event("diagnostic", detail="capture_started"))

    def done(self):
        self.states.clear()

    async def client_connected(self, client):
        # Pinned mitmproxy 12.3.1 bridge. Keep private API use confined to this adapter.
        proxy = ctx.master.addons.get("proxyserver")
        handler = proxy.connections.get(client.id) if proxy else None
        io = handler.transports.get(client) if handler else None
        writer = io.writer if io else None
        try:
            pid = writer.get_extra_info("pid") if writer else None
        except (KeyError, AttributeError):
            pid = None
        if pid:
            info = await asyncio.to_thread(process_info, pid, "native_redirector")
        else:
            # Linux redirector 0.12.16 omits PID metadata; refresh after the socket exists.
            await self.engine.sensor.refresh()
            info = self.engine.sensor.resolve(client.peername, client.sockname)
        if handler:
            # Connection-scoped metadata, not request payloads or credentials.
            handler._watchtower_process = info
        self.engine.submit(
            self.engine.event(
                "connection",
                connection_id=client.id,
                process=info,
                detail=f"accepted_connection;native_pid_hint={pid if isinstance(pid, int) else 0}",
            )
        )

    def _process(self, client) -> ProcessInfo:
        proxy = ctx.master.addons.get("proxyserver")
        handler = proxy.connections.get(client.id) if proxy else None
        info = getattr(handler, "_watchtower_process", None)
        if info and info.pid is not None:
            return info
        return self.engine.sensor.resolve(client.peername)

    def _target(self, flow: http.HTTPFlow) -> Endpoint:
        request = flow.request
        host = request.host
        sni = flow.client_conn.sni
        # A redirector may expose the destination IP as request.host. Recover the
        # configured DNS name only when both TLS and HTTP identify that same host.
        if request.scheme == "https" and flow.client_conn.tls_established and sni:
            if request.pretty_host.lower() == sni.lower():
                host = sni
        return endpoint(host, request.port, request.scheme)

    def requestheaders(self, flow: http.HTTPFlow):
        if flow.request.method == "CONNECT":
            return
        target = self._target(flow)
        if not self.engine.config.inspects(target.host, target.port):
            flow.request.stream = True
            return
        if len(self.states) >= self.max_flows:
            self.engine.submit(
                self.engine.event(
                    "diagnostic",
                    flow_id=flow.id,
                    capture_issue="inflight_capture_limit",
                )
            )
            flow.request.stream = True
            return
        path = flow.request.path
        recognition = recognize(path, b"", flow.request.method)
        state = CaptureState(
            target=target,
            process=self._process(flow.client_conn),
        )
        self.states[flow.id] = state

        def stream_request(chunk: bytes):
            state.request_bytes += len(chunk)
            available = self.engine.config.body_limit - len(state.prefix)
            if available > 0:
                state.prefix.extend(chunk[:available])
            return chunk

        flow.request.stream = stream_request
        event = self.engine.event(
            "request_headers",
            flow_id=flow.id,
            connection_id=flow.client_conn.id,
            endpoint=target,
            process=state.process,
            visibility="headers",
            protocol=recognition.protocol,
            operation=recognition.operation,
            ai_classification="suspected" if recognition.protocol or target.provider else "unknown",
        )
        if self.engine.config.inspection_scope == "all":
            event.visibility = "metadata"
            event.protocol = None
            event.operation = None
            event.ai_classification = "unknown"
        self.engine.submit(event)

    def request(self, flow: http.HTTPFlow):
        state = self.states.get(flow.id)
        if state is None:
            return
        if not state.request_bytes and flow.request.raw_content:
            content = flow.request.raw_content
            state.request_bytes = len(content)
            state.prefix.extend(content[: self.engine.config.body_limit])
        truncated = state.request_bytes > self.engine.config.body_limit
        encoded = flow.request.headers.get("content-encoding", "identity") != "identity"
        recognition = recognize(
            flow.request.path,
            b"" if truncated or encoded else bytes(state.prefix),
            flow.request.method,
        )
        state.ai_recognized = recognition.recognized
        target = state.target.model_copy()
        event = self.engine.event(
            "request",
            flow_id=flow.id,
            connection_id=flow.client_conn.id,
            endpoint=target,
            process=state.process,
            visibility="partial" if truncated or encoded else "content",
            capture_issue="request_body_limit"
            if truncated
            else ("encoded_body_not_parsed" if encoded else None),
            protocol=recognition.protocol,
            operation=recognition.operation,
            model=recognition.model,
            ai_classification="recognized"
            if recognition.recognized
            else ("suspected" if recognition.protocol or target.provider else "unknown"),
        )
        credentials = []
        if self.engine.config.inspection_scope == "all" and not recognition.recognized:
            event.visibility = "metadata"
            event.protocol = None
            event.operation = None
            event.model = None
        elif recognition.protocol:
            credentials = extract(
                list(flow.request.headers.items(multi=True)),
                urlsplit(flow.request.path).query,
                google_api=recognition.protocol == "gemini",
            )
        self.engine.submit(event, credentials, validate=bool(credentials))
        state.prefix.clear()

    def responseheaders(self, flow: http.HTTPFlow):
        state = self.states.get(flow.id)
        if state is None:
            flow.response.stream = True
            return

        def stream_response(chunk: bytes):
            state.response_bytes += len(chunk)
            return chunk

        flow.response.stream = stream_response

    def response(self, flow: http.HTTPFlow):
        state = self.states.pop(flow.id, None)
        if state is None:
            return
        recognition = recognize(flow.request.path, b"", flow.request.method)
        event = self.engine.event(
            "response",
            flow_id=flow.id,
            connection_id=flow.client_conn.id,
            endpoint=state.target,
            process=state.process,
            visibility="headers",
            protocol=recognition.protocol,
            operation=recognition.operation,
            status_code=flow.response.status_code,
            response_bytes=state.response_bytes,
            response_streamed=True,
        )
        if self.engine.config.inspection_scope == "all" and not state.ai_recognized:
            event.visibility = "metadata"
            event.protocol = None
            event.operation = None
        self.engine.submit(event)

    def error(self, flow: http.HTTPFlow):
        state = self.states.pop(flow.id, None)
        self.engine.submit(
            self.engine.event(
                "diagnostic",
                flow_id=flow.id,
                connection_id=flow.client_conn.id,
                capture_issue="http_transport_error",
                process=state.process if state else ProcessInfo(),
            )
        )

    def tls_failed_client(self, data):
        self._tls_failure(data, "client_tls_failed")

    def tls_failed_server(self, data):
        self._tls_failure(data, "upstream_tls_failed")

    def _tls_failure(self, data, issue):
        address = data.context.server.address
        self.engine.submit(
            self.engine.event(
                "connection",
                connection_id=data.context.client.id,
                endpoint=endpoint(*address, "https") if address else None,
                process=self._process(data.context.client),
                capture_issue=issue,
            )
        )

    def tcp_start(self, flow):
        address = flow.server_conn.address
        self.engine.submit(
            self.engine.event(
                "connection",
                connection_id=flow.client_conn.id,
                endpoint=endpoint(*address) if address else None,
                process=self._process(flow.client_conn),
                capture_issue="unparsed_tcp",
            )
        )

    def tcp_message(self, flow):
        # Unknown protocols are metadata-only, never accumulated as plaintext.
        flow.messages.clear()

    def udp_start(self, flow):
        address = flow.server_conn.address
        target = endpoint(*address) if address else None
        if target:
            target.transport = "udp"
        self.engine.submit(
            self.engine.event(
                "connection",
                connection_id=flow.client_conn.id,
                endpoint=target,
                capture_issue="unparsed_udp",
            )
        )

    def udp_message(self, flow):
        flow.messages.clear()
