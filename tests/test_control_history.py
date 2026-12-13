"""``get_control_history``: the reply to ``gethistory`` is a bare JSON list,
without an LL envelope and without anything that names the control."""

from __future__ import annotations

import asyncio
import json

import pytest
from _fake_miniserver import FakeMiniserver, ll
from test_structure_over_websocket import _HttpSession

from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.exceptions import (
    LoxoneCommandError,
    LoxoneConnectionError,
    LoxoneTimeOutError,
)


def _entry(uuid: str) -> dict:
    return {
        "ts": 1797189863,
        "trigger": "user",
        "triggerType": "user",
        "triggerUuid": "0",
        "what": uuid,
        "impacts": ["New mode: automatic"],
    }


class HistoryMiniserver(FakeMiniserver):
    """``reply`` maps the uuid of a ``gethistory`` command to what comes back."""

    reply = staticmethod(lambda ms, uuid: ms._reply(json.dumps([_entry(uuid)]).encode()))

    def _answer(self, command: str) -> None:
        if command.startswith("jdev/sps/io/") and command.endswith("/gethistory"):
            self.reply(self, command.split("/")[3])
        else:
            super()._answer(command)


class _Session:
    """A listening connection to a fake Miniserver."""

    def __init__(self, monkeypatch):
        self.conn = LoxoneConnection("192.0.2.1", "user", "password", port=8080)
        self.ms: HistoryMiniserver = None
        self.messages: list = []

        async def connect(*args, **kwargs):
            self.ms = HistoryMiniserver(self.conn)
            return self.ms

        class Client(conn_mod.LoxoneAsyncHttpClient):
            def __init__(self, *args, **kwargs):
                kwargs["session"] = _HttpSession()
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(conn_mod, "LoxoneAsyncHttpClient", Client)
        monkeypatch.setattr(conn_mod.wslib, "connect", connect)

    async def __aenter__(self):
        self.task = asyncio.create_task(self.conn.start_listening(callback=self.messages.append))
        for _ in range(200):
            if self.ms and "jdev/sps/enablebinstatusupdate" in self.ms.sent:
                return self
            await asyncio.sleep(0.01)
        raise AssertionError("session did not start")

    async def __aexit__(self, *args):
        await self.conn.close()
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)


@pytest.fixture
def session(monkeypatch):
    return _Session(monkeypatch)


@pytest.mark.asyncio
async def test_returns_the_entries(session):
    async with session as s:
        assert await s.conn.get_control_history("uuid-a") == [_entry("uuid-a")]
        assert "jdev/sps/io/uuid-a/gethistory" in s.ms.sent
        assert s.ms.raw_sent[-1].startswith("jdev/sys/enc/")


@pytest.mark.asyncio
async def test_other_replies_do_not_answer_the_request(session):
    def reply(ms, uuid):
        ms._reply(ll("dev/sps/io/other/on", "1"))
        ms._reply(json.dumps([_entry(uuid)]).encode())

    async with session as s:
        s.ms.reply = reply
        assert await s.conn.get_control_history("uuid-a") == [_entry("uuid-a")]


@pytest.mark.asyncio
async def test_error_reply_raises(session):
    async with session as s:
        s.ms.reply = lambda ms, uuid: ms._reply(ll(f"dev/sps/io/{uuid}/gethistory", "", 404))
        with pytest.raises(LoxoneCommandError) as error:
            await s.conn.get_control_history("uuid-a")
        assert error.value.code == 404


@pytest.mark.asyncio
async def test_no_reply_times_out_and_the_next_request_works(session, monkeypatch):
    monkeypatch.setattr(conn_mod, "CONTROL_HISTORY_TIMEOUT", 0.05)
    async with session as s:
        s.ms.reply = lambda ms, uuid: None
        with pytest.raises(LoxoneTimeOutError):
            await s.conn.get_control_history("uuid-a")
        del s.ms.reply
        assert await s.conn.get_control_history("uuid-b") == [_entry("uuid-b")]


@pytest.mark.asyncio
async def test_concurrent_requests_each_get_their_own_list(session):
    async with session as s:
        first, second = await asyncio.gather(
            s.conn.get_control_history("uuid-a"),
            s.conn.get_control_history("uuid-b"),
        )
        assert first == [_entry("uuid-a")]
        assert second == [_entry("uuid-b")]


@pytest.mark.asyncio
async def test_close_ends_a_waiting_request(session):
    async with session as s:
        s.ms.reply = lambda ms, uuid: None
        request = asyncio.create_task(s.conn.get_control_history("uuid-a"))
        await asyncio.sleep(0.05)
        await s.conn.close()
        with pytest.raises(LoxoneConnectionError):
            await asyncio.wait_for(request, timeout=1)


@pytest.mark.asyncio
async def test_without_connection_raises_at_once(session):
    with pytest.raises(LoxoneConnectionError):
        await asyncio.wait_for(session.conn.get_control_history("uuid-a"), timeout=1)


@pytest.mark.asyncio
async def test_uuid_is_required(session):
    with pytest.raises(ValueError):
        await session.conn.get_control_history("")
