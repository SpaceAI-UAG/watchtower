import json

import pytest

from watchtower.events import read_events


def test_reader_waits_for_complete_final_record(state):
    path = state / "events.jsonl"
    path.write_text('{"complete":true}\n{"unfinished":')
    assert list(read_events(path)) == [{"complete": True}]
    with path.open("a") as stream:
        stream.write("false}\n")
    assert list(read_events(path)) == [{"complete": True}, {"unfinished": False}]


def test_reader_does_not_hide_corrupted_complete_records(state):
    path = state / "events.jsonl"
    path.write_text("invalid json\n")
    with pytest.raises(json.JSONDecodeError):
        list(read_events(path))
