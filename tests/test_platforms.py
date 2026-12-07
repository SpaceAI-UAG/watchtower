from watchtower.models import ProcessInfo
from watchtower.platforms import Sensor, SocketRecord


def test_ambiguous_source_address_never_invents_process_attribution():
    sensor = Sensor(None, 10)
    sensor.records = [
        SocketRecord(
            ("::1", 4000),
            ("::1", 5000),
            "tcp",
            ProcessInfo(pid=1, started_at=1, attribution="socket_snapshot"),
        ),
        SocketRecord(
            ("::1", 4000),
            ("::1", 6000),
            "tcp",
            ProcessInfo(pid=2, started_at=2, attribution="socket_snapshot"),
        ),
    ]
    assert sensor.resolve(("::1", 4000)).pid is None
    assert sensor.resolve(("::1", 4000), ("::1", 6000)).pid == 2
