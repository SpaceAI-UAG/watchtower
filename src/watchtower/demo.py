"""Loopback-only demo viewer for synthetic captures in the Linux test VM."""

import argparse
import json
import platform
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


def read_demo(database: Path) -> list[dict]:
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=1) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT e.event_id, e.timestamp, e.endpoint_host, e.endpoint_port, e.model, "
            "e.pid, e.protocol, e.flow_id, e.data_json, c.secret, c.fingerprint, "
            "m.headers_json, m.body AS request_body, r.body AS response_body, "
            "r.status_code, r.complete, r.body_truncated, v.data_json AS validation_json "
            "FROM events e JOIN credentials c ON c.event_id=e.event_id "
            "JOIN http_messages m ON m.event_id=e.event_id AND m.direction='request' "
            "JOIN http_messages r ON r.flow_id=e.flow_id AND r.direction='response' "
            "LEFT JOIN events v ON v.flow_id=e.flow_id AND v.event_type='validation' "
            "WHERE e.event_type='request' AND e.model LIKE 'stand-db-smoke-%' "
            "AND c.secret LIKE 'dummy-watchtower-stand-%' "
            "ORDER BY e.timestamp DESC LIMIT 30"
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        event = json.loads(item.pop("data_json"))
        item["process"] = event["process"]
        item["headers"] = json.loads(item.pop("headers_json"))
        validation_json = item.pop("validation_json")
        item["validation"] = {"authorization": "unknown", "reason": "not_configured"}
        sources = [event]
        if validation_json:
            sources.append(json.loads(validation_json))
        for source in sources:
            for observation in source["credentials"]:
                if observation["fingerprint"] == item["fingerprint"]:
                    item["validation"] = observation["validation"]
                    break
        for name in ("request_body", "response_body"):
            item[name] = item[name].decode("utf-8", errors="replace")
        result.append(item)
    return result


class DemoServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, state, smoke_script):
        super().__init__(("127.0.0.1", port), DemoHandler)
        self.state = state
        self.smoke_script = smoke_script
        self.job_lock = threading.Lock()
        self.job = {"running": False, "message": "Готов к показу"}

    def run_demo(self):
        message = "Не удалось запустить проверку. Проверьте журнал службы."
        try:
            result = subprocess.run(
                [sys.executable, str(self.smoke_script), "--policy-demo"],
                capture_output=True,
                timeout=45,
                check=False,
            )
            message = (
                "4 запроса: HTTP/HTTPS 200. Свои и неизвестные ключи проверены валидатором."
                if result.returncode == 0
                else "Демонстрация завершилась с ошибкой. Проверьте журнал службы."
            )
            print(f"demo smoke returncode={result.returncode}", flush=True)
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"demo smoke failed: {type(error).__name__}", flush=True)
            message = "Не удалось запустить проверку. Проверьте журнал службы."
        finally:
            with self.job_lock:
                self.job = {"running": False, "message": message}


class DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def valid_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def reply(self, status, data, content_type="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.valid_host():
            self.reply(403, b"{}")
            return
        path = urlsplit(self.path).path
        if path == "/":
            self.reply(
                200, Path(__file__).with_name("demo.html").read_bytes(), "text/html; charset=utf-8"
            )
        elif path == "/api/state":
            try:
                rows = read_demo(self.server.state / "watchtower.sqlite3")
                with self.server.job_lock:
                    job = dict(self.server.job)
                data = {
                    "records": rows,
                    "job": job,
                    "platform": f"Linux {platform.release()} · {platform.machine()}",
                    "database": str(self.server.state / "watchtower.sqlite3"),
                }
                self.reply(200, json.dumps(data, ensure_ascii=False).encode())
            except (OSError, sqlite3.Error, ValueError):
                self.reply(503, b'{"error":"database_unavailable"}')
        else:
            self.reply(404, b"{}")

    def do_POST(self):
        expected_origin = f"http://{self.headers.get('Host')}"
        if (
            not self.valid_host()
            or self.headers.get("Origin") not in {None, expected_origin}
            or self.headers.get("Content-Type", "").split(";")[0] != "application/json"
        ):
            self.reply(403, b"{}")
            return
        if self.path != "/api/run":
            self.reply(404, b"{}")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.reply(400, b"{}")
            return
        if not 0 <= size <= 1024:
            self.reply(413, b"{}")
            return
        self.rfile.read(size)
        with self.server.job_lock:
            if self.server.job["running"]:
                self.reply(409, b'{"running":true}')
                return
            self.server.job = {"running": True, "message": "Отправляем четыре AI-запроса…"}
        threading.Thread(target=self.server.run_demo, daemon=True).start()
        self.reply(202, b'{"running":true}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/watchtower"))
    parser.add_argument(
        "--smoke-script", type=Path, default=Path("/opt/watchtower/scripts/smoke-stand.py")
    )
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("run the demo viewer inside the Linux VM")
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    if not args.smoke_script.is_file():
        parser.error("smoke script is missing")
    server = DemoServer(
        args.port, args.state_dir.expanduser().resolve(), args.smoke_script.resolve()
    )
    try:
        print(f"Watchtower demo: http://127.0.0.1:{args.port}", flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
