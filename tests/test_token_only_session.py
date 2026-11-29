"""Login, refresh and persistence with a stored token and no password.

The password is only needed to request a new token. With a valid stored
token the connection logs in with ``authwithtoken``, refreshes it with
``refreshjwt`` and hands every new token to the token store, and it keeps
the public key pin when doing so.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib

import pytest
from _fake_miniserver import STRUCTURE, FakeMiniserver
from test_structure_over_websocket import _RSA, _HttpSession

from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.exceptions import LoxoneUnauthorisedError
from pyloxone_api.loxone_token import LOXONE_EPOCH

BINDING = {"url": "192.0.2.1:8080", "port": 8080, "user": "user"}
PIN = "sha256:" + hashlib.sha256(_RSA.publickey().export_key("DER")).hexdigest()


class _Store:
    """Behaves like the integration's store: save merges into the data."""

    def __init__(self, data=None) -> None:
        self.data = dict(data or {})
        self.saved: list[dict] = []

    def load(self):
        return dict(self.data) if self.data else None

    def save(self, token) -> None:
        self.saved.append(token)
        if token is not None:
            self.data = {**self.data, **token}


def _valid_token(token: str = "TOKEN") -> dict:
    valid = (datetime.datetime.now() - LOXONE_EPOCH).total_seconds() + 3_000_000
    return {
        "token": token,
        "valid_until": valid,
        "hash_alg": "SHA256",
        "unsecure_password": False,
        "binding": BINDING,
        "public_key_pin": PIN,
    }


def _conn(store: _Store) -> LoxoneConnection:
    return LoxoneConnection(
        "192.0.2.1", "user", "", port=8080, token_store=store
    )


@pytest.fixture
def ws(monkeypatch):
    """Each websocket connect gets a FakeMiniserver for the connection under test."""
    created: list[FakeMiniserver] = []
    holder: dict = {}

    async def fake_connect(*args, **kwargs):
        ms = FakeMiniserver(holder["conn"])
        created.append(ms)
        return ms

    monkeypatch.setattr(conn_mod.wslib, "connect", fake_connect)
    holder["created"] = created
    return holder


async def _wait_for(predicate, timeout=3.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not predicate():
        if loop.time() > end:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_stored_token_logs_in_without_password(ws):
    store = _Store({**_valid_token(), "token": "TOKEN"})
    conn = _conn(store)
    ws["conn"] = conn

    await conn.open(session=_HttpSession(), connect_websocket=False)

    sent = ws["created"][0].sent
    assert conn.structure_file["controls"] == STRUCTURE["controls"]
    assert any(c.startswith("authwithtoken/") for c in sent)
    assert not any(c.startswith("jdev/sys/getjwt/") for c in sent)


@pytest.mark.asyncio
async def test_refresh_without_password_saves_new_token_and_keeps_pin(ws):
    store = _Store(_valid_token())
    conn = _conn(store)
    ws["conn"] = conn
    created = ws["created"]
    await conn.open(session=_HttpSession(), connect_websocket=False)

    task = asyncio.create_task(conn.start_listening())
    try:
        # created[0] is the bootstrap session of open(); the listening
        # session is the second websocket.
        await _wait_for(lambda: len(created) == 2 and "jdev/sps/enablebinstatusupdate" in created[1].sent)

        await conn.async_refresh_token(timeout=5)

        sent = created[1].sent
        assert any(c.startswith("jdev/sys/refreshjwt/") for c in sent)
        assert conn.get_token_dict()["token"] == "TOKEN2"
        assert store.saved[-1]["token"] == "TOKEN2"
        assert store.data["token"] == "TOKEN2"
        assert store.data["public_key_pin"] == PIN
    finally:
        await conn.close()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_login_without_token_and_password_is_refused(ws):
    store = _Store({})
    conn = _conn(store)
    ws["conn"] = conn

    with pytest.raises(LoxoneUnauthorisedError):
        await conn.open(session=_HttpSession(), connect_websocket=False)

    assert ws["created"] == [], "no websocket may be opened without a way to log in"
    assert store.saved == []


@pytest.mark.asyncio
async def test_expired_token_without_password_is_refused(ws):
    """An expired token cannot log in, and without a password there is no
    fallback: refuse before opening a websocket."""
    expired = _valid_token()
    expired["valid_until"] = 1  # long past
    store = _Store(expired)
    conn = _conn(store)
    ws["conn"] = conn

    with pytest.raises(LoxoneUnauthorisedError):
        await conn.open(session=_HttpSession(), connect_websocket=False)

    assert ws["created"] == []
