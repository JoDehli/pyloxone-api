"""``get_file``: an icon file over the authenticated HTTP request."""

from __future__ import annotations

import asyncio

import pytest
from aiohttp import web
from test_http_command import UUID, _connection, conn, http  # noqa: F401

from pyloxone_api import connection as conn_mod
from pyloxone_api.exceptions import (
    LoxoneCommandError,
    LoxoneConnectionError,
    LoxoneRequestError,
    LoxoneTimeOutError,
)

SVG = b'<svg viewBox="0 0 24 24"><path d="M0 0h24"/></svg>'
PNG = b"\x89PNG\r\n\x1a\n\x00\xff\x80"
ICON = "IconsFilled/house.svg"
ICON_UUID = "00000000-0000-0020-2000000000000000"


@pytest.mark.parametrize("data", [SVG, PNG])
async def test_returns_the_file_unchanged(http, conn, data):  # noqa: F811
    http.answer = lambda command: web.Response(body=data)
    assert await conn.get_file(ICON) == data
    assert http.commands == [ICON]
    assert http.auth[0].startswith("autht=")
    # Nothing goes over the websocket.
    assert ICON not in conn.ws.sent


@pytest.mark.parametrize(
    ("path", "sent"),
    [
        ("Icons/house-2.svg", "Icons/house-2.svg"),
        ("Icons/Tür a?b.svg", "Icons/T%C3%BCr%20a%3Fb.svg"),
        (f"{ICON_UUID}.svg", f"{ICON_UUID}.svg"),
        (f"{ICON_UUID}.png", f"{ICON_UUID}.png"),
        (ICON_UUID, ICON_UUID),
    ],
)
async def test_icon_paths(http, conn, path, sent):  # noqa: F811
    http.answer = lambda command: web.Response(body=SVG)
    assert await conn.get_file(path) == SVG
    assert http.commands == [sent]


@pytest.mark.parametrize(
    "path",
    [
        "",
        None,
        3,
        "data/LoxAPP3.json",
        f"jdev/sps/io/{UUID}/on",
        "/Icons/a.svg",
        "Icons/",
        "Icons/..",
        "Icons/../data/LoxAPP3.json",
        "Icons/a/b.svg",
        "Icons\\a.svg",
        "Icons/a\\b.svg",
        "Icons/a.svg\n",
        "Icons/a\0.svg",
        "house.svg",
        f"{ICON_UUID}/on",
        f"{ICON_UUID}.json",
    ],
)
async def test_other_paths_are_not_sent(http, conn, path):  # noqa: F811
    with pytest.raises(ValueError, match="icon"):
        await conn.get_file(path)
    assert http.raw_paths == []


@pytest.mark.parametrize("status", [401, 404, 500])
async def test_error_status(http, conn, status):  # noqa: F811
    http.answer = lambda command: web.Response(body=b"<html></html>", status=status)
    with pytest.raises(LoxoneCommandError) as error:
        await conn.get_file(ICON)
    assert error.value.code == status
    assert len(http.commands) == 1


async def test_error_code_in_the_envelope(http, conn):  # noqa: F811
    http.answer = lambda command: http.ll("", code=404)
    with pytest.raises(LoxoneCommandError) as error:
        await conn.get_file(ICON)
    assert error.value.code == 404


@pytest.mark.parametrize("body", [b"", b'{"LL": {"value": "x", "code": "200"}}', b"{}"])
async def test_a_reply_without_a_file(http, conn, body):  # noqa: F811
    http.answer = lambda command: web.Response(body=body)
    with pytest.raises(LoxoneRequestError):
        await conn.get_file(ICON)


async def test_not_connected(http):  # noqa: F811
    with pytest.raises(LoxoneConnectionError):
        await _connection(http.port).get_file(ICON)
    assert http.raw_paths == []


async def test_a_late_reply_does_not_reach_the_next_file(http, conn, monkeypatch):  # noqa: F811
    http.answer = lambda command: web.Response(body=command.encode())
    http.before_answer = lambda: asyncio.sleep(0.2)
    monkeypatch.setattr(conn_mod, "HTTP_COMMAND_TIMEOUT", 0.1)
    with pytest.raises(LoxoneTimeOutError):
        await conn.get_file("Icons/a.svg")
    monkeypatch.setattr(conn_mod, "HTTP_COMMAND_TIMEOUT", 5)
    assert await conn.get_file("Icons/b.svg") == b"Icons/b.svg"


async def test_files_and_commands_take_turns(http, conn):  # noqa: F811
    http.before_answer = lambda: asyncio.sleep(0.02)
    http.answer = lambda command: (
        web.Response(body=SVG) if command == ICON else http.ll("ok")
    )
    replies = await asyncio.gather(
        conn.get_file(ICON), conn.http_command(UUID, "get/actual"), conn.get_file(ICON)
    )
    assert replies == [SVG, "ok", SVG]
    assert http.max_active == 1
