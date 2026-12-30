"""``http_command``: one encrypted HTTP request per command, next to the websocket.

A real local HTTP server plays the Miniserver, so the URL encoding on the wire
is tested too. It decrypts ``jdev/sys/enc/{cipher}?sk={session key}`` with its
private RSA key and checks the token hash against the key it handed out.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import traceback
import urllib.parse
from base64 import b64decode

import aiohttp
import pytest
from _fake_miniserver import FakeMiniserver, ll
from aiohttp import web
from Crypto.Cipher import AES, PKCS1_v1_5
from test_structure_over_websocket import _CERT, _RSA

from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.exceptions import (
    LoxoneCommandError,
    LoxoneConnectionError,
    LoxoneException,
    LoxoneRequestError,
    LoxoneTimeOutError,
    LoxoneTokenError,
)

USER = "Jörg&Co+1"
PASSWORD = "example-password"
UUID = "1b2c3d4e-0000-1111-ffff504f94aabbcc"


class HttpMiniserver:
    """``answer`` maps a decrypted command to a ``web.Response``."""

    def __init__(self):
        self.keys: list[str] = []
        self.commands: list[str] = []
        self.auth: list[str] = []
        self.session_keys: list[str] = []
        self.salts: list[str] = []
        self.raw_paths: list[str] = []
        self.headers: list = []
        self.active = self.max_active = 0
        self.answer = lambda command: self.ll({"n1": {"actual": 1.5}})
        self.key_answer = None
        self.before_answer = None
        self.before_key = None

    @staticmethod
    def ll(value, code=200, status=200) -> web.Response:
        return web.Response(body=ll("dev/sps/io/x", value, code), status=status)

    async def handle(self, request: web.Request) -> web.Response:
        self.transport = request.transport
        path = request.raw_path
        if path == "/jdev/cfg/apiKey":
            info = {"version": "17.0.1", "snr": "504F94AABBCC", "local": True}
            return self.ll(json.dumps(info))
        if path == "/jdev/cfg/api":
            return self.ll("{'hasEventSlots': true}")
        if path == "/jdev/sys/getPublicKey":
            return self.ll(_CERT)
        self.raw_paths.append(path)
        self.headers.append(request.headers)
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if path == "/jdev/sys/getkey":
                return await self._getkey()
            return await self._command(path)
        finally:
            self.active -= 1

    async def _getkey(self) -> web.Response:
        self.keys.append(hashlib.sha256(str(len(self.keys)).encode()).hexdigest())
        if self.before_key:
            await self.before_key()
        if self.key_answer:
            return self.key_answer()
        return self.ll(self.keys[-1])

    async def _command(self, path: str) -> web.Response:
        cipher, _, sk = path.removeprefix("/jdev/sys/enc/").partition("?sk=")
        # URI component encoding: nothing reserved is left in either part.
        assert not set("/+=?&") & set(cipher + sk)
        session_key = PKCS1_v1_5.new(_RSA).decrypt(
            b64decode(urllib.parse.unquote(sk)), b""
        )
        aes_key, iv = session_key.decode().split(":")
        aes = AES.new(bytes.fromhex(aes_key), AES.MODE_CBC, bytes.fromhex(iv))
        plain = aes.decrypt(b64decode(urllib.parse.unquote(cipher)))
        # Zero byte padding, and at least one zero byte ends the text.
        assert plain.endswith(b"\0")
        word, salt, command = plain.rstrip(b"\0").decode("ascii").split("/", 2)
        assert word == "salt"
        self.session_keys.append(session_key.decode())
        self.salts.append(salt)
        command, _, auth = command.partition("?")
        self.commands.append(command)
        self.auth.append(auth)
        if self.before_answer:
            await self.before_answer()
        return self.answer(command)


@pytest.fixture
async def http():
    ms = HttpMiniserver()
    app = web.Application()
    app.router.add_route("GET", "/{path:.*}", ms.handle)
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=0.1)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    ms.port = site._server.sockets[0].getsockname()[1]
    yield ms
    await runner.cleanup()


def _connection(port: int) -> LoxoneConnection:
    return LoxoneConnection("127.0.0.1", USER, PASSWORD, port=port)


@pytest.fixture
async def conn(http, monkeypatch):
    """A logged-in, listening connection. ``conn.ws`` is the fake websocket."""
    connection = _connection(http.port)

    async def connect(*args, **kwargs):
        connection.ws = FakeMiniserver(connection)
        return connection.ws

    monkeypatch.setattr(conn_mod.wslib, "connect", connect)
    connection.ws = None
    task = asyncio.create_task(connection.start_listening())
    await _until(
        lambda: connection.ws
        and "jdev/sps/enablebinstatusupdate" in connection.ws.sent
    )
    connection.listen_task = task
    yield connection
    await connection.close()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def _until(predicate):
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.005)


def _state(conn) -> tuple:
    return (
        conn._key,
        conn._hash_alg,
        conn._user_salt,
        conn._salt,
        conn._salt_used_count,
        conn._salt_time_stamp,
        conn._aes_key,
        conn._iv,
        conn._session_key,
        conn._connection_epoch,
        conn.get_token_dict(),
        conn._message_queue.qsize(),
        len(conn._secured_queue),
        conn.connection,
        conn.is_connected,
        conn._authenticated_event.is_set(),
        conn._reconnect_event.is_set(),
        conn._shutdown_event.is_set(),
        conn._outage_active,
        conn._auth_failure,
        conn._closed,
    )


# The request ---------------------------------------------------------------


async def test_sends_the_command_encrypted_with_a_token_hash(http, conn):
    reply = await conn.http_command(UUID, "getNodeValue/day/uuid1,uuid2")

    assert reply == {"n1": {"actual": 1.5}}
    assert http.commands == [f"jdev/sps/io/{UUID}/getNodeValue/day/uuid1,uuid2"]
    assert http.raw_paths[0] == "/jdev/sys/getkey"
    expected = hmac.new(bytes.fromhex(http.keys[0]), b"TOKEN", "sha256").hexdigest()
    assert http.auth == [f"autht={expected}&user=J%C3%B6rg%26Co%2B1"]
    assert not any("Authorization" in headers for headers in http.headers)
    wire = "".join(http.raw_paths)
    for secret in (expected, "J%C3%B6rg", "TOKEN", PASSWORD, UUID):
        assert secret not in wire


async def test_uses_the_hash_algorithm_of_the_connection(http, conn):
    conn._hash_alg = "SHA1"
    await conn.http_command(UUID, "get/actual")
    expected = hmac.new(bytes.fromhex(http.keys[0]), b"TOKEN", "sha1").hexdigest()
    assert http.auth[0].startswith(f"autht={expected}&")


async def test_every_command_uses_new_keys(http, conn):
    for _ in range(2):
        await conn.http_command(UUID, "get/actual")
    for values in (http.keys, http.session_keys, http.salts, http.auth):
        assert len(set(values)) == 2
    assert conn._aes_key.hex() not in "".join(http.session_keys)


async def test_special_characters_cannot_change_the_login(http, conn):
    await conn.http_command(UUID, "set/ä b?user=x&y#z%\0")
    assert http.commands == [
        f"jdev/sps/io/{UUID}/set/%C3%A4%20b%3Fuser=x%26y%23z%25%00"
    ]
    assert http.auth[0].endswith("&user=J%C3%B6rg%26Co%2B1")


@pytest.mark.parametrize("length", range(1, 18))
async def test_every_length_is_terminated_by_a_zero_byte(http, conn, length):
    await conn.http_command(UUID, "x" * length)
    assert http.commands == [f"jdev/sps/io/{UUID}/{'x' * length}"]


@pytest.mark.parametrize("args", [("", "get"), (None, "get"), (UUID, ""), (UUID, 1)])
async def test_arguments_are_checked(http, conn, args):
    with pytest.raises(ValueError):
        await conn.http_command(*args)
    assert http.raw_paths == []


async def test_uses_the_current_address(http, conn):
    port = http.port
    conn._apply_url("http", "127.0.0.1:1")
    with pytest.raises(LoxoneConnectionError):
        await conn.http_command(UUID, "get/actual")
    conn._apply_url("http", f"127.0.0.1:{port}")
    await conn.http_command(UUID, "get/actual")
    assert len(http.commands) == 1


# The reply -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"a": 1}, {"a": 1}),
        ('{"a": 1.5}', {"a": 1.5}),
        ("[1, 2]", [1, 2]),
        ("1", "1"),
        (1, "1"),
        ("true", "true"),
        ("text", "text"),
        ("{no json", "{no json"),
        ("", ""),
    ],
)
async def test_value_of_the_envelope(http, conn, value, expected):
    http.answer = lambda command: http.ll(value)
    reply = await conn.http_command(UUID, "get/actual")
    assert reply == expected
    assert type(reply) is type(expected)


@pytest.mark.parametrize(
    ("body", "expected"),
    [('{"a": 1}', {"a": 1}), ("[]", []), ("Hinweis ü", "Hinweis ü")],
)
async def test_reply_without_an_envelope(http, conn, body, expected):
    http.answer = lambda command: web.Response(text=body)
    assert await conn.http_command(UUID, "get/actual") == expected


@pytest.mark.parametrize("body", [b"\xff\xfe", b'{"LL": {"value": "1"}}', b'{"LL": 1}'])
async def test_unreadable_reply(http, conn, body):
    http.answer = lambda command: web.Response(body=body)
    with pytest.raises(LoxoneRequestError):
        await conn.http_command(UUID, "get/actual")


# Errors hit the caller only ------------------------------------------------


@pytest.mark.parametrize("code", [401, 403, 404, 423, 500, 503])
@pytest.mark.parametrize("as_status", [True, False])
async def test_error_is_raised_once_and_changes_nothing(http, conn, code, as_status):
    states = []
    conn._on_state = states.append
    before = _state(conn)
    http.answer = lambda command: http.ll("", code, code if as_status else 200)

    with pytest.raises(LoxoneCommandError) as error:
        await conn.http_command(UUID, "get/actual")

    assert error.value.code == code
    assert len(http.commands) == len(http.keys) == 1
    await asyncio.sleep(0.02)
    assert _state(conn) == before
    assert states == []
    assert not conn.listen_task.done()
    http.answer = lambda command: http.ll("ok")
    assert await conn.http_command(UUID, "get/actual") == "ok"


async def test_success_changes_nothing(http, conn):
    before = _state(conn)
    await conn.http_command(UUID, "get/actual")
    assert _state(conn) == before


@pytest.mark.parametrize(
    "key_answer",
    [
        lambda: HttpMiniserver.ll(""),
        lambda: HttpMiniserver.ll("not hex"),
        lambda: HttpMiniserver.ll({"a": 1}),
        lambda: HttpMiniserver.ll("4142", 500),
        lambda: web.Response(status=503),
        lambda: web.Response(text="no key"),
    ],
)
async def test_without_a_usable_key_the_command_is_not_sent(http, conn, key_answer):
    http.key_answer = key_answer
    with pytest.raises((LoxoneCommandError, LoxoneRequestError)):
        await conn.http_command(UUID, "get/actual")
    assert http.commands == []


@pytest.mark.parametrize("hook", ["before_key", "before_answer"])
async def test_a_dropped_request_is_not_repeated(http, conn, hook):
    """aiohttp repeats a GET by itself when the server closes without a reply."""

    async def drop():
        http.transport.close()

    setattr(http, hook, drop)
    with pytest.raises(LoxoneConnectionError):
        await conn.http_command(UUID, "get/actual")
    await asyncio.sleep(0.05)
    assert len(http.keys) == 1
    assert len(http.commands) == (hook == "before_answer")


async def test_redirects_are_not_followed(http, conn):
    http.answer = lambda command: web.Response(
        status=302, headers={"Location": "/jdev/sys/getkey"}
    )
    with pytest.raises(LoxoneCommandError):
        await conn.http_command(UUID, "get/actual")
    assert len(http.raw_paths) == 2


# Not sent at all -----------------------------------------------------------


async def test_not_sent_before_the_login(http):
    with pytest.raises(LoxoneConnectionError):
        await _connection(http.port).http_command(UUID, "get/actual")
    assert http.raw_paths == []


async def test_not_sent_while_reconnecting(http, conn):
    await conn.ws.close()
    assert conn._authenticated_event.is_set()
    with pytest.raises(LoxoneConnectionError):
        await conn.http_command(UUID, "get/actual")
    assert http.raw_paths == []


async def test_not_sent_on_a_new_session_before_its_login(http, conn):
    conn._authenticated_event.clear()
    with pytest.raises(LoxoneConnectionError):
        await conn.http_command(UUID, "get/actual")
    assert http.raw_paths == []


async def test_not_sent_after_close(http, conn):
    await conn.close()
    with pytest.raises(LoxoneConnectionError):
        await conn.http_command(UUID, "get/actual")
    assert http.raw_paths == []


@pytest.mark.parametrize("valid_until", [0, -1, 100])
async def test_not_sent_with_an_expired_token(http, conn, valid_until):
    conn._token.valid_until = valid_until
    with pytest.raises(LoxoneTokenError):
        await conn.http_command(UUID, "get/actual")
    assert http.raw_paths == []


async def test_not_sent_without_a_token(http, conn):
    conn.reset_token()
    with pytest.raises(LoxoneTokenError):
        await conn.http_command(UUID, "get/actual")
    assert http.raw_paths == []


async def _drop(conn):
    await conn.ws.close()


async def _close(conn):
    await conn.close()


async def _new_session(conn):
    conn._connection_epoch += 1


@pytest.mark.parametrize("event", [_drop, _close, _new_session])
async def test_connection_lost_after_getkey(http, conn, event):
    http.before_key = lambda: event(conn)
    with pytest.raises(LoxoneConnectionError):
        await conn.http_command(UUID, "get/actual")
    assert http.commands == []


async def test_token_refreshed_after_getkey(http, conn):
    async def refresh():
        conn._token.token = "TOKEN2"

    http.before_key = refresh
    await conn.http_command(UUID, "get/actual")
    expected = hmac.new(bytes.fromhex(http.keys[0]), b"TOKEN2", "sha256").hexdigest()
    assert expected in http.auth[0]


# One at a time, limited in time --------------------------------------------


async def test_one_request_at_a_time(http, conn):
    async def slow():
        await asyncio.sleep(0.01)

    http.before_answer = http.before_key = slow
    http.answer = lambda command: http.ll(command.rsplit("/", 1)[1])
    replies = await asyncio.gather(
        *(conn.http_command(UUID, f"get/{n}") for n in "abc")
    )
    assert replies == ["a", "b", "c"]
    assert http.max_active == 1


def test_limit_is_ten_seconds():
    assert conn_mod.HTTP_COMMAND_TIMEOUT == 10


@pytest.mark.parametrize("hook", ["before_key", "before_answer"])
async def test_timeout_frees_the_lock(http, conn, monkeypatch, hook):
    monkeypatch.setattr(conn_mod, "HTTP_COMMAND_TIMEOUT", 0.1)
    setattr(http, hook, lambda: asyncio.sleep(30))
    before = _state(conn)
    with pytest.raises(LoxoneTimeOutError):
        await conn.http_command(UUID, "get/actual")
    assert _state(conn) == before
    monkeypatch.setattr(conn_mod, "HTTP_COMMAND_TIMEOUT", 5)
    setattr(http, hook, None)
    assert await conn.http_command(UUID, "get/actual")


async def test_cancel_is_passed_on_and_frees_the_lock(http, conn):
    http.before_answer = lambda: asyncio.sleep(30)
    request = asyncio.create_task(conn.http_command(UUID, "get/actual"))
    waiting = asyncio.create_task(conn.http_command(UUID, "get/day"))
    await _until(lambda: http.commands)
    request.cancel()
    waiting.cancel()
    for task in (request, waiting):
        with pytest.raises(asyncio.CancelledError):
            await task
    http.before_answer = None
    assert await conn.http_command(UUID, "get/actual")


async def test_websocket_commands_go_on_while_a_request_hangs(http, conn):
    hang = asyncio.Event()
    http.before_answer = hang.wait
    request = asyncio.create_task(conn.http_command(UUID, "get/actual"))
    await _until(lambda: http.commands)

    await conn.send_websocket_command("uuid-b", "on")
    await _until(lambda: "jdev/sps/io/uuid-b/on" in conn.ws.sent)
    # A token refresh over the websocket works too, with its own key.
    assert (await conn.async_refresh_token(timeout=2))["token"] == "TOKEN2"

    assert not request.done()
    assert not any(UUID in command for command in conn.ws.sent)
    hang.set()
    assert await request == {"n1": {"actual": 1.5}}


# The aiohttp session -------------------------------------------------------


async def test_session_of_open_is_used_and_stays_open(http, monkeypatch):
    connection = _connection(http.port)

    async def connect(*args, **kwargs):
        connection.ws = FakeMiniserver(connection)
        return connection.ws

    monkeypatch.setattr(conn_mod.wslib, "connect", connect)
    created = []
    real = aiohttp.ClientSession

    async with real() as shared:

        def factory(*args, **kwargs):
            created.append(real(*args, **kwargs))
            return created[-1]

        monkeypatch.setattr(aiohttp, "ClientSession", factory)
        await connection.open(session=shared, connect_websocket=False)
        task = asyncio.create_task(connection.start_listening())
        await _until(connection._authenticated_event.is_set)
        await connection.http_command(UUID, "get/actual")
        assert created == []
        assert not shared.closed

    # The application closed its session: a separate one, closed after use.
    await connection.http_command(UUID, "get/actual")
    assert len(created) == 1
    assert created[0].closed
    await connection.close()
    await asyncio.gather(task, return_exceptions=True)


# Nothing secret in logs or errors ------------------------------------------


@pytest.mark.parametrize("case", ["ok", "401", "echo", "timeout", "network", "key"])
async def test_no_secrets_in_logs_or_errors(http, conn, monkeypatch, caplog, case):
    def echo(status):
        # The reply repeats the whole decrypted command.
        text = f"{http.commands[-1]}?{http.auth[-1]}"
        return web.Response(body=ll(text, text, status), status=status)

    if case == "ok":
        http.answer = lambda command: http.ll("ok")
    elif case == "401":
        http.answer = lambda command: echo(401)
    elif case == "echo":
        http.answer = lambda command: web.Response(
            text='{"LL": "' + http.auth[-1] + '"}'
        )
    elif case == "timeout":
        monkeypatch.setattr(conn_mod, "HTTP_COMMAND_TIMEOUT", 0.1)
        http.before_answer = lambda: asyncio.sleep(30)
    elif case == "network":
        # Not HTTP: aiohttp's error quotes the whole URL.
        async def garbage():
            http.transport.write(b"garbage\r\n\r\n")

        http.before_answer = garbage
    elif case == "key":
        http.key_answer = lambda: http.ll("xyz" + http.keys[-1])

    text = ""
    with caplog.at_level(logging.DEBUG):
        try:
            await conn.http_command(UUID, "get/actual")
        except (LoxoneException, LoxoneConnectionError) as error:
            text = "".join(traceback.format_exception(error))
            while error:
                text += repr(error)
                error = error.__context__
        else:
            assert case == "ok"
    text += caplog.text
    secrets = ["TOKEN", "autht=", "J%C3%B6rg", "Jörg", "sk=", "sys/enc/", PASSWORD]
    secrets += http.keys + [a[6:70] for a in http.auth]
    for session_key in http.session_keys:
        secrets += session_key.split(":")
    assert [secret for secret in secrets if secret in text] == []
