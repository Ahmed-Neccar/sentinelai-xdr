from types import SimpleNamespace
from uuid import uuid4

from test_commercial_queue import sensor


def test_ack_is_generated_only_for_applied_device_policy():
    target = str(uuid4())
    revision = str(uuid4())
    args = SimpleNamespace(batch_size=25, flush_seconds=5)
    policy = dict(sensor_id=target, batch_size=8, flush_seconds=2)
    for bad in (dict(policy, sensor_id=str(uuid4())), dict(policy, batch_size=True), {}):
        assert sensor.apply_delivery(args, bad, revision, target) is None
        assert (args.batch_size, args.flush_seconds) == (25, 5)
    ack = sensor.apply_delivery(args, policy, revision, target)
    assert ack == dict(revision=revision, batch_size=8, flush_seconds=2)
    assert (args.batch_size, args.flush_seconds) == (8, 2)
    assert sensor.apply_delivery(args, policy, None, target) is None
    assert sensor.apply_delivery(args, policy, "invalid", target) is None
