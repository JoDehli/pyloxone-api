"""The reconnect backoff starts over once a session has been stable.

The attempt counter of ``run()`` used to grow over the lifetime of the
process: after about seven drops, weeks apart, every reconnect waited a
minute. Short sessions must still back off, or a connection that is accepted
and closed again and again would be retried every second.
"""

from __future__ import annotations

import pytest

from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.const import STABLE_SESSION_SECONDS
from pyloxone_api.exceptions import LoxoneConnectionError


async def _delays(monkeypatch, sessions) -> list[float]:
    """Run one session per entry and return the wait after each of them.

    An entry is the number of seconds between login and drop; ``None`` is a
    session that failed before the login.
    """
    conn = LoxoneConnection(
        host="192.0.2.1", username="user", password="password", port=8080
    )
    remaining = list(sessions)
    now = 1000.0
    delays: list[float] = []
    original_sleep = conn_mod.asyncio.sleep

    async def fake_start_listening(self, callback=None):
        nonlocal now
        if not remaining:
            self._shutdown_event.set()
            return
        duration = remaining.pop(0)
        if duration is None:
            now += STABLE_SESSION_SECONDS * 2  # a long outage is no session
        else:
            await self._on_authenticated()
            now += duration
        raise LoxoneConnectionError("dropped")

    async def fake_close(self):
        return None

    async def record_sleep(delay):
        if delay:
            delays.append(delay)
        await original_sleep(0)

    monkeypatch.setattr(LoxoneConnection, "start_listening", fake_start_listening)
    monkeypatch.setattr(LoxoneConnection, "_safe_close", fake_close)
    monkeypatch.setattr(conn_mod.asyncio, "sleep", record_sleep)
    monkeypatch.setattr(conn_mod.time, "monotonic", lambda: now)
    monkeypatch.setattr(conn_mod.random, "random", lambda: 0.5)  # no jitter
    await conn.run(base_delay=1.0, max_delay=60.0)
    return delays


@pytest.mark.asyncio
async def test_stable_sessions_start_over(monkeypatch):
    assert await _delays(monkeypatch, [STABLE_SESSION_SECONDS] * 8) == [1.0] * 8


@pytest.mark.asyncio
async def test_short_sessions_keep_backing_off(monkeypatch):
    short = STABLE_SESSION_SECONDS - 1
    assert await _delays(monkeypatch, [short] * 8) == [1, 2, 4, 8, 16, 32, 60, 60]


@pytest.mark.asyncio
async def test_failed_logins_keep_backing_off(monkeypatch):
    """Neither the outage nor an earlier stable session counts for them."""
    sessions = [STABLE_SESSION_SECONDS, None, None, None, STABLE_SESSION_SECONDS]
    assert await _delays(monkeypatch, sessions) == [1, 2, 4, 8, 1]
