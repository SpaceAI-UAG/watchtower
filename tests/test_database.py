import json
import sqlite3

import pytest
from mitmproxy import http
from test_capture import StandaloneCapture, flow

from watchtower.config import Config
from watchtower.engine import Engine

SECRET = "dummy-database-key"
PROMPT = "PRIVATE-DATABASE-PROMPT"
ANSWER = b'data: {"answer":"PRIVATE-DATABASE-ANSWER"}\n\n'


async def exchange(config, *, raw=True, ordinary=False, budget=None, cancelled=False):
    config.database_enabled = True
    config.store_raw = raw
    config.inspection_scope = "all"
    engine = Engine(config)
    capture = StandaloneCapture(engine)
    if budget is not None:
        capture.raw_budget = budget
    value = flow(path="/v1/responses", headers={"Authorization": f"Bearer {SECRET}"})
    body = json.dumps(
        {"model": "database-model", "document" if ordinary else "input": PROMPT}
    ).encode()
    await engine.start()
    capture.requestheaders(value)
    assert value.request.stream(body) == body
    capture.request(value)
    value.response = http.Response.make(200, headers={"Content-Type": "text/event-stream"})
    capture.responseheaders(value)
    assert value.response.stream(ANSWER) == ANSWER
    if cancelled:
        capture.error(value)
    else:
        capture.response(value)
    await engine.queue.join()
    assert capture.raw_buffered == 0
    await engine.close()
    return value.id, body


async def test_raw_ai_exchange_stores_key_headers_prompt_and_stream_response(config):
    flow_id, body = await exchange(config)
    with sqlite3.connect(config.database_file) as database:
        rows = database.execute(
            "SELECT direction, body, body_bytes, body_truncated, complete FROM http_messages "
            "WHERE flow_id=? ORDER BY direction",
            (flow_id,),
        ).fetchall()
        assert rows == [("request", body, len(body), 0, 1), ("response", ANSWER, len(ANSWER), 0, 1)]
        key, fingerprint = database.execute(
            "SELECT secret, fingerprint FROM credentials"
        ).fetchone()
        assert key == SECRET
        assert fingerprint.startswith("hmac-sha256:")
        headers = database.execute(
            "SELECT headers_json FROM http_messages WHERE direction='request'"
        ).fetchone()[0]
        assert SECRET in headers
        assert database.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert config.database_file.stat().st_mode & 0o777 == 0o600
    for marker in (SECRET, PROMPT, "PRIVATE-DATABASE-ANSWER"):
        assert marker not in config.event_file.read_text()
    # Reopening appends observations without recreating the database or identity.
    await exchange(config)
    with sqlite3.connect(config.database_file) as database:
        assert database.execute("SELECT count(*) FROM credentials").fetchone()[0] == 2
        assert database.execute("SELECT count(DISTINCT device_id) FROM events").fetchone()[0] == 1


@pytest.mark.parametrize("raw,ordinary", [(False, False), (True, True)])
async def test_raw_is_opt_in_and_non_ai_traffic_stays_metadata_only(config, raw, ordinary):
    await exchange(config, raw=raw, ordinary=ordinary)
    with sqlite3.connect(config.database_file) as database:
        assert database.execute("SELECT count(*) FROM events").fetchone()[0] >= 3
        assert database.execute("SELECT count(*) FROM http_messages").fetchone()[0] == 0
        assert database.execute("SELECT count(*) FROM credentials").fetchone()[0] == 0
    assert SECRET.encode() not in config.database_file.read_bytes()
    assert PROMPT.encode() not in config.database_file.read_bytes()


async def test_bounded_buffers_preserve_forwarding_and_mark_incomplete_response(config):
    _, body = await exchange(config, budget=16, cancelled=True)
    with sqlite3.connect(config.database_file) as database:
        rows = database.execute(
            "SELECT direction, body, body_bytes, body_truncated, complete "
            "FROM http_messages ORDER BY direction"
        ).fetchall()
        assert rows == [
            ("request", body[:16], len(body), 1, 1),
            ("response", ANSWER[:16], len(ANSWER), 1, 0),
        ]


async def test_database_errors_do_not_stop_jsonl_or_expose_exception_details(
    config, monkeypatch, capsys
):
    config.database_enabled = True
    engine = Engine(config)

    def broken(*args):
        raise sqlite3.OperationalError(SECRET)

    monkeypatch.setattr(engine.database, "write", broken)
    await engine.start()
    engine.submit(engine.event("request", model="still-recorded"))
    await engine.queue.join()
    await engine.close()
    assert engine.database_failures == 2
    assert "still-recorded" in config.event_file.read_text()
    assert SECRET not in capsys.readouterr().err


def test_raw_without_database_is_rejected_and_default_is_disabled():
    assert not Config().database_enabled
    assert not Config().store_raw
    with pytest.raises(ValueError, match="raw_storage_requires_database"):
        Config(store_raw=True)
