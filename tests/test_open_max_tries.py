"""``open(max_tries=...)`` limits the HTTP attempts of that one bootstrap.

A login form cannot wait for five attempts with backoff when the address has
a typo. The limit holds for this ``open()`` only; a reconnect keeps the default.
"""

from __future__ import annotations

import json

import aiohttp
import pytest
from Crypto.PublicKey import RSA

from pyloxone_api import connection as connection_module
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.const import (
    CMD_GET_API_CONFIG,
    CMD_GET_API_KEY,
    CMD_GET_PUBLIC_KEY,
    RECONNECT_TRIES,
)


def _conn() -> LoxoneConnection:
    return LoxoneConnection(
        host="192.0.2.1", username="user", password="password", port=8080
    )


class _UnreachableSession:
    closed = False

    def __init__(self):
        self.calls = 0

    def get(self, url, **kwargs):
        self.calls += 1
        raise aiohttp.ClientConnectionError("Cannot connect to host")


@pytest.fixture
def sleeps(monkeypatch):
    """Record the pauses between attempts without waiting."""
    recorded: list[float] = []

    async def fake_sleep(delay):
        recorded.append(delay)

    monkeypatch.setattr(connection_module.asyncio, "sleep", fake_sleep)
    return recorded


async def test_one_try_makes_one_request_without_a_pause(sleeps):
    session = _UnreachableSession()
    with pytest.raises(ConnectionError):
        await _conn().open(session, connect_websocket=False, max_tries=1)
    assert session.calls == 1
    assert sleeps == []


async def test_default_stays_at_five_tries(sleeps):
    session = _UnreachableSession()
    with pytest.raises(ConnectionError):
        await _conn().open(session, connect_websocket=False)
    assert session.calls == RECONNECT_TRIES == 5
    assert len(sleeps) == 4


@pytest.mark.parametrize("value", [0, -1, True, False, 1.0, "1", None])
async def test_invalid_value_is_rejected_before_any_request(value):
    session = _UnreachableSession()
    with pytest.raises(ValueError, match="max_tries"):
        await _conn().open(session, max_tries=value)
    assert session.calls == 0


async def test_limit_holds_for_all_requests_but_not_for_a_reconnect(monkeypatch):
    public_key = RSA.generate(1024).publickey().export_key().decode()
    values = {
        CMD_GET_API_KEY: json.dumps({"version": "17.0.0", "local": True}),
        CMD_GET_API_CONFIG: json.dumps({"hasEventSlots": True}),
        CMD_GET_PUBLIC_KEY: public_key,
    }
    requests: list[tuple[str, int]] = []

    async def fetch(url, connector, *, max_tries=RECONNECT_TRIES, **kwargs):
        requests.append((url, max_tries))
        reply = {"LL": {"control": url, "code": "200", "value": values[url]}}
        return json.dumps(reply).encode(), url

    async def no_structure():
        return None

    class _StopBeforeWebsocket(Exception):
        pass

    async def stop():
        raise _StopBeforeWebsocket

    conn = _conn()
    monkeypatch.setattr(conn, "_get_with_retry", fetch)
    monkeypatch.setattr(conn, "_load_structure_via_session", no_structure)
    monkeypatch.setattr(conn, "_connect_websocket", stop)
    commands = [CMD_GET_API_KEY, CMD_GET_API_CONFIG, CMD_GET_PUBLIC_KEY]

    with pytest.raises(_StopBeforeWebsocket):
        await conn.open(max_tries=1)
    assert requests == [(command, 1) for command in commands]

    requests.clear()
    with pytest.raises(_StopBeforeWebsocket):
        await conn.start_listening()
    assert requests == [(command, RECONNECT_TRIES) for command in commands]
