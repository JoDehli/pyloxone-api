"""``get_control_notes``: the reply to ``controlnotes`` is the bare text, without
an LL envelope and without anything that names the control."""

from __future__ import annotations

import asyncio
import json

import pytest
from _fake_miniserver import ll
from test_control_history import HistoryMiniserver, _entry, _Session

from pyloxone_api import connection as conn_mod
from pyloxone_api.exceptions import LoxoneCommandError, LoxoneTimeOutError

NOTE = "Ein Hinweis für den Baustein"


@pytest.fixture
def session(monkeypatch):
    plain = HistoryMiniserver._answer

    def answer(self, command: str) -> None:
        if command.startswith("jdev/sps/io/") and command.endswith("/controlnotes"):
            self.notes(self, command.split("/")[3])
        else:
            plain(self, command)

    monkeypatch.setattr(HistoryMiniserver, "_answer", answer)
    monkeypatch.setattr(
        HistoryMiniserver,
        "notes",
        staticmethod(lambda ms, uuid: ms._reply(f"{NOTE} {uuid}".encode())),
        raising=False,
    )
    return _Session(monkeypatch)


@pytest.mark.asyncio
async def test_returns_the_text(session):
    async with session as s:
        assert await s.conn.get_control_notes("uuid-a") == f"{NOTE} uuid-a"
        assert "jdev/sps/io/uuid-a/controlnotes" in s.ms.sent


@pytest.mark.asyncio
async def test_other_replies_do_not_answer_the_request(session):
    def reply(ms, uuid):
        ms._reply(ll("dev/sps/io/other/on", "1"))
        ms._reply(NOTE.encode())

    async with session as s:
        s.ms.notes = reply
        assert await s.conn.get_control_notes("uuid-a") == NOTE


@pytest.mark.asyncio
async def test_error_reply_raises(session):
    async with session as s:
        s.ms.notes = lambda ms, uuid: ms._reply(ll(f"dev/sps/io/{uuid}/controlnotes", "", 404))
        with pytest.raises(LoxoneCommandError) as error:
            await s.conn.get_control_notes("uuid-a")
        assert error.value.code == 404


@pytest.mark.asyncio
async def test_no_reply_times_out(session, monkeypatch):
    monkeypatch.setattr(conn_mod, "CONTROL_NOTES_TIMEOUT", 0.05)
    async with session as s:
        s.ms.notes = lambda ms, uuid: None
        with pytest.raises(LoxoneTimeOutError):
            await s.conn.get_control_notes("uuid-a")


@pytest.mark.asyncio
async def test_notes_and_history_do_not_take_each_others_reply(session):
    async with session as s:
        note, entries = await asyncio.gather(
            s.conn.get_control_notes("uuid-a"),
            s.conn.get_control_history("uuid-b"),
        )
        assert note == f"{NOTE} uuid-a"
        assert entries == [_entry("uuid-b")]


@pytest.mark.asyncio
async def test_a_note_may_look_like_json(session):
    text = json.dumps([1, 2])
    async with session as s:
        s.ms.notes = lambda ms, uuid: ms._reply(text.encode())
        assert await s.conn.get_control_notes("uuid-a") == text


@pytest.mark.asyncio
async def test_uuid_is_required(session):
    with pytest.raises(ValueError):
        await session.conn.get_control_notes("")
