"""Persist actual captured traffic, including private test-only material."""

import json
import sqlite3

import pytest
from test_lifecycle import running_agent
from test_proxy import PROMPT, SECRET, SSE, wait_events
from test_proxy import state as state
from test_proxy import upstream as upstream

pytestmark = pytest.mark.integration


def test_database_records_real_http_https_streams_and_survives_restart(state, upstream):
    http, https, _ = upstream
    for cycle in range(2):
        with running_agent(
            state, upstream, inspection_scope="all", database_enabled=True, store_raw=True
        ) as (_, client, directory):
            for scheme, host, port in (
                ("http", "127.0.0.1", http.server_port),
                ("https", "localhost", https.server_port),
            ):
                model = f"database-{cycle}-{scheme}"
                response = client.post(
                    f"{scheme}://{host}:{port}/v1/responses?test_stream=1",
                    headers={"Authorization": f"Bearer {SECRET}"},
                    json={"model": model, "input": PROMPT},
                )
                assert response.status_code == 200
                assert response.content == SSE
                wait_events(
                    directory,
                    lambda rows, model=model: any(
                        r["event_type"] == "response"
                        and any(
                            req["event_type"] == "request"
                            and req["model"] == model
                            and req["flow_id"] == r["flow_id"]
                            for req in rows
                        )
                        for r in rows
                    ),
                )
        with sqlite3.connect(directory / "watchtower.sqlite3") as database:
            records = database.execute(
                "SELECT e.model, c.secret, m.body, r.body FROM events e "
                "JOIN credentials c ON c.event_id=e.event_id "
                "JOIN http_messages m ON m.event_id=e.event_id "
                "JOIN http_messages r ON r.flow_id=e.flow_id AND r.direction='response' "
                "WHERE e.event_type='request' ORDER BY e.timestamp"
            ).fetchall()
            assert len(records) == 2 * (cycle + 1)
            for model, key, body, answer in records:
                assert key == SECRET
                assert json.loads(body)["input"] == PROMPT
                assert json.loads(body)["model"] == model
                assert answer == SSE
            diagnostics = database.execute(
                "SELECT data_json FROM events WHERE event_type='diagnostic'"
            ).fetchall()
            assert all(
                "database_failures=0" in row[0] for row in diagnostics if "shutdown_" in row[0]
            )
