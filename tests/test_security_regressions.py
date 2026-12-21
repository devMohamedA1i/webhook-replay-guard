import pytest

from sec_webhook_replay_guard.core import ReplayGuard, sign


def test_future_timestamp_does_not_wipe_existing_nonces():
    guard = ReplayGuard(tolerance_seconds=300)
    secret = "test-secret"
    body = b'{"ok":true}'

    sig1 = sign(secret, body, 1000, "evt-1")
    assert guard.verify(secret, body, 1000, "evt-1", sig1, now=1000).allowed is True

    sig2 = sign(secret, body, 1290, "evt-2")
    assert guard.verify(secret, body, 1290, "evt-2", sig2, now=1010).allowed is True

    replay = guard.verify(secret, body, 1000, "evt-1", sig1, now=1011)
    assert replay.allowed is False
    assert replay.reason == "nonce already seen"


def test_rejects_nan_and_inf_timestamps():
    guard = ReplayGuard(tolerance_seconds=300)
    for bad_ts in ("nan", "inf", "-inf", float("nan")):
        decision = guard.check("evt-nan", bad_ts, now=1000)
        assert decision.allowed is False


def test_rejects_dot_in_nonce():
    guard = ReplayGuard(tolerance_seconds=300)
    decision = guard.check("a.b", 1000, now=1000)
    assert decision.allowed is False
    with pytest.raises(ValueError):
        sign("test-secret", b"body", 1000, "a.b")
