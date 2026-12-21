"""Nonce + timestamp anti-replay cache for webhooks."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from collections import deque
from dataclasses import dataclass


def sign(secret, body, timestamp, nonce):
    nonce_str = str(nonce)
    if not nonce_str or "." in nonce_str:
        raise ValueError("nonce must be non-empty and must not contain '.'")
    ts = float(timestamp)
    if not math.isfinite(ts):
        raise ValueError("invalid timestamp")
    message = f"{int(ts)}.{nonce_str}.".encode() + body
    return "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class ReplayDecision:
    allowed: bool
    reason: str = ""

    def to_dict(self):
        return {"allowed": self.allowed, "reason": self.reason}


class ReplayGuard:
    def __init__(self, tolerance_seconds=300, max_nonces=10000, clock=time.time):
        if tolerance_seconds < 0 or max_nonces < 1:
            raise ValueError("invalid replay guard configuration")
        self.tolerance_seconds = float(tolerance_seconds)
        self.max_nonces = int(max_nonces)
        self.clock = clock
        self._nonces: dict[str, float] = {}
        self._order: deque[str] = deque()

    def _prune(self, now):
        cutoff = now - self.tolerance_seconds
        expired = [nonce for nonce, ts in self._nonces.items() if ts < cutoff]
        for nonce in expired:
            del self._nonces[nonce]
        if expired:
            self._order = deque(n for n in self._order if n in self._nonces)

    def seen(self, nonce, now=None):
        now = self.clock() if now is None else float(now)
        self._prune(now)
        return nonce in self._nonces

    def check(self, nonce, timestamp, now=None):
        now = self.clock() if now is None else float(now)
        if not math.isfinite(now):
            return ReplayDecision(False, "invalid clock")
        self._prune(now)
        nonce_str = str(nonce) if nonce is not None else ""
        if not nonce_str or "." in nonce_str:
            return ReplayDecision(False, "invalid nonce" if nonce_str else "missing nonce")
        try:
            ts = float(timestamp)
        except Exception:
            return ReplayDecision(False, "invalid timestamp")
        if not math.isfinite(ts):
            return ReplayDecision(False, "invalid timestamp")
        if abs(now - ts) > self.tolerance_seconds:
            return ReplayDecision(False, "timestamp outside tolerance")
        if nonce_str in self._nonces:
            return ReplayDecision(False, "nonce already seen")
        return ReplayDecision(True, "")

    def record(self, nonce, timestamp=None, now=None):
        entry_ts = self.clock() if timestamp is None else float(timestamp)
        prune_now = entry_ts if now is None else float(now)
        if not (math.isfinite(entry_ts) and math.isfinite(prune_now)):
            raise ValueError("invalid timestamp")
        self._prune(prune_now)
        if nonce in self._nonces:
            return False
        self._nonces[nonce] = entry_ts
        self._order.append(nonce)
        while len(self._order) > self.max_nonces:
            oldest = self._order.popleft()
            self._nonces.pop(oldest, None)
        return True

    def verify(self, secret, body, timestamp, nonce, signature, now=None):
        now_val = self.clock() if now is None else float(now)
        decision = self.check(nonce, timestamp, now=now_val)
        if not decision.allowed:
            return decision
        try:
            ts = int(float(timestamp))
        except Exception:
            return ReplayDecision(False, "invalid timestamp")
        expected = sign(secret, body, ts, nonce)
        if not hmac.compare_digest(expected, signature or ""):
            return ReplayDecision(False, "invalid signature")
        self.record(nonce, max(now_val, float(ts)), now=now_val)
        return ReplayDecision(True, "")

    @property
    def cached_nonces(self):
        return len(self._nonces)
