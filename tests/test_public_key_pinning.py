"""Pinning the Miniserver's public key (trust on first use).

The spec asks to verify the Miniserver certificate against the Loxone root
certificate stored on the client. Loxone does not publish that certificate,
so the library pins the key it saw first and refuses a different one later.
"""

from __future__ import annotations

import hashlib

import pytest
from _fake_miniserver import FakeMiniserver
from Crypto.PublicKey import RSA
from test_connection_unit import _FakeHttpSession

from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.exceptions import (
    LoxoneConnectionError,
    LoxonePublicKeyMismatchError,
)

_RSA = RSA.generate(2048)

EXPECTED_PIN = "sha256:" + hashlib.sha256(_RSA.publickey().export_key("DER")).hexdigest()
OTHER_PIN = "sha256:" + "0" * 64
BINDING = {"url": "192.0.2.1:8080", "port": 8080, "user": "user"}


class _Store:
    def __init__(self, data):
        self.data = data
        self.saved = []

    def load(self):
        return self.data

    def save(self, token):
        self.saved.append(token)


_CONNS: list[LoxoneConnection] = []


def _conn(**kwargs) -> LoxoneConnection:
    conn = LoxoneConnection("192.0.2.1", "user", "password", port=8080, **kwargs)
    _CONNS.append(conn)
    return conn


@pytest.fixture(autouse=True)
def _fake_websocket(monkeypatch):
    """The HTTP bootstrap loads the structure file over a websocket session."""

    async def fake_connect(*args, **kwargs):
        return FakeMiniserver(_CONNS[-1])

    monkeypatch.setattr(conn_mod.wslib, "connect", fake_connect)


async def _bootstrap(conn: LoxoneConnection) -> None:
    """HTTP bootstrap only: getPublicKey answers with ``_RSA``."""
    session = _FakeHttpSession(_RSA.publickey().export_key().decode())
    await conn.open(session=session, connect_websocket=False)


@pytest.mark.asyncio
async def test_first_connect_learns_the_pin():
    conn = _conn()
    assert conn.public_key_pin is None

    await _bootstrap(conn)

    assert conn.public_key_pin == EXPECTED_PIN
    assert conn.get_token_dict()["public_key_pin"] == EXPECTED_PIN


@pytest.mark.asyncio
async def test_matching_pin_is_accepted():
    conn = _conn(public_key_pin=EXPECTED_PIN)
    await _bootstrap(conn)
    assert conn.public_key_pin == EXPECTED_PIN


@pytest.mark.asyncio
async def test_other_key_is_refused():
    conn = _conn(public_key_pin=OTHER_PIN)
    with pytest.raises(LoxonePublicKeyMismatchError, match="public key"):
        await _bootstrap(conn)
    assert conn.public_key_pin == OTHER_PIN


def test_mismatch_is_final_for_run():
    """Retrying cannot help; the user has to confirm the new key."""
    assert not issubclass(LoxonePublicKeyMismatchError, LoxoneConnectionError)
    assert not issubclass(
        LoxonePublicKeyMismatchError, LoxoneConnection.RETRYABLE_SESSION_ERRORS
    )


@pytest.mark.asyncio
async def test_pin_is_restored_from_the_token_store():
    store = _Store({"token": "", "public_key_pin": OTHER_PIN, "binding": BINDING})
    conn = _conn(token_store=store)
    with pytest.raises(LoxonePublicKeyMismatchError):
        await _bootstrap(conn)


@pytest.mark.asyncio
async def test_pin_of_another_connection_is_not_restored():
    other = {**BINDING, "url": "192.0.2.99:8080"}
    store = _Store({"token": "", "public_key_pin": OTHER_PIN, "binding": other})
    conn = _conn(token_store=store)
    await _bootstrap(conn)
    assert conn.public_key_pin == EXPECTED_PIN


@pytest.mark.asyncio
async def test_pin_from_token_argument():
    conn = _conn(token={"token": "", "public_key_pin": OTHER_PIN})
    with pytest.raises(LoxonePublicKeyMismatchError):
        await _bootstrap(conn)


@pytest.mark.asyncio
async def test_newly_learned_pin_is_saved_when_a_token_exists():
    """With a stored token the session logs in with authwithtoken and no new
    token is saved, so the pin is saved right away."""
    import datetime

    from pyloxone_api.loxone_token import LOXONE_EPOCH

    valid = (datetime.datetime.now() - LOXONE_EPOCH).total_seconds() + 100_000
    store = _Store({"token": "T", "valid_until": valid, "hash_alg": "SHA256", "binding": BINDING})
    conn = _conn(token_store=store)

    await _bootstrap(conn)

    assert store.saved and store.saved[-1]["public_key_pin"] == EXPECTED_PIN


@pytest.mark.asyncio
async def test_newly_learned_pin_reaches_the_token_callback():
    """An app that only passes token_change_callback (no token_store) must
    also get the pin, or it is lost at the next start."""
    import datetime

    from pyloxone_api.loxone_token import LOXONE_EPOCH

    valid = (datetime.datetime.now() - LOXONE_EPOCH).total_seconds() + 100_000
    seen = []
    conn = _conn(
        token={"token": "T", "valid_until": valid, "hash_alg": "SHA256"},
        token_change_callback=seen.append,
    )

    await _bootstrap(conn)

    assert seen and seen[-1]["public_key_pin"] == EXPECTED_PIN


@pytest.mark.parametrize("bad",["", "abc", "sha256:xyz", "sha1:" + "0" * 40, 5])
def test_invalid_pin_is_rejected(bad):
    with pytest.raises(ValueError):
        _conn(public_key_pin=bad)


def test_pin_is_case_insensitive():
    conn = _conn(public_key_pin=EXPECTED_PIN.upper().replace("SHA256:", "sha256:"))
    assert conn.public_key_pin == EXPECTED_PIN


def test_other_rsa_key_gives_other_pin():
    other = RSA.generate(1024).publickey().export_key("DER")
    assert "sha256:" + hashlib.sha256(other).hexdigest() != EXPECTED_PIN


@pytest.mark.asyncio
async def test_run_does_not_retry_a_pin_mismatch(monkeypatch, caplog):
    """A changed Miniserver key is final: no retry, a clear log line, state failed."""
    conn = _conn()
    calls = []

    async def failing_start_listening(callback=None):
        calls.append(1)
        raise LoxonePublicKeyMismatchError("different key")

    monkeypatch.setattr(conn, "start_listening", failing_start_listening)
    states = []

    with pytest.raises(LoxonePublicKeyMismatchError):
        await conn.run(on_state=states.append)

    assert len(calls) == 1
    assert states[-1] == "failed"
    assert "not retrying" in caplog.text
    assert "unexpected error" not in caplog.text
