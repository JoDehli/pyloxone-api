"""Two-step login (TOTP) for ``getjwt``.

A user with two-step verification gets code 468 ("client too old") from a
client that does not announce it knows the second step. A client that sends
``?method=totp`` gets code 460 with ``{"otp": {"methods": [...], "length": 6}}``,
and logs in with ``?method=totp&otp=<hash>``, where ``hash`` is the lowercase
hex of ``HMAC-SHA256(key=hex-decoded getkey2 key, message=digits of the code)``.

The measured replies come from a Miniserver with firmware 17.3.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re

import pytest
from _fake_miniserver import FakeMiniserver
from test_structure_over_websocket import _HttpSession

from pyloxone_api import LoxoneTwoStepError, LoxoneUnauthorisedError
from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.message import MessageType, parse_message

KEY = "41424344"  # getkey2 key, hex
CHALLENGE = {"otp": {"methods": ["totp"], "default": "totp", "unavailable": {}, "length": 6}}


def _conn(version=(17, 3, 11, 18), **kwargs) -> LoxoneConnection:
    conn = LoxoneConnection("192.0.2.1", "user", "password", port=8080, **kwargs)
    conn.miniserver_version = list(version)
    conn._key = KEY
    return conn


def _otp_hash(code: str, key: str = KEY) -> str:
    return hmac.new(bytes.fromhex(key), code.encode(), hashlib.sha256).hexdigest()


def _getjwt_reply(code: int, value):
    return parse_message(
        json.dumps(
            {"LL": {"control": "jdev/sys/getjwt/hash/user/4/uuid/info", "value": value, "code": str(code)}}
        ),
        MessageType.TEXT,
    )


class TestRequestCommand:
    def test_announces_totp_from_17_3_11_18(self):
        cmd = _conn()._token_request_command("HASH")
        assert cmd.endswith("?method=totp")

    @pytest.mark.parametrize(
        "version", [(), (10, 2), (16, 2, 4, 6), (17, 3, 11, 17), (17, 2, 10, 21)]
    )
    def test_older_firmware_gets_the_plain_command(self, version):
        cmd = _conn(version)._token_request_command("HASH")
        assert "?" not in cmd

    def test_newer_firmware_announces_totp(self):
        assert _conn((17, 3, 12, 1))._token_request_command("H").endswith("?method=totp")
        assert _conn((18, 0, 0, 0))._token_request_command("H").endswith("?method=totp")

    def test_code_is_sent_as_hmac_of_its_digits(self):
        cmd = _conn(otp="123456")._token_request_command("HASH")
        assert cmd.endswith(f"?method=totp&otp={_otp_hash('123456')}")

    def test_code_with_separators_uses_only_the_digits(self):
        cmd = _conn(otp="123 456")._token_request_command("HASH")
        assert cmd.endswith(f"&otp={_otp_hash('123456')}")

    def test_hash_uses_the_current_getkey2_key(self):
        conn = _conn(otp="123456")
        conn._key = "00FF00FF"
        cmd = conn._token_request_command("HASH")
        assert cmd.endswith(f"&otp={_otp_hash('123456', '00FF00FF')}")

    def test_code_is_used_once(self):
        """A reconnect must not replay a code the Miniserver already saw."""
        conn = _conn(otp="123456")
        conn._token_request_command("HASH")
        assert conn._token_request_command("HASH").endswith("?method=totp")

    def test_code_on_old_firmware_is_not_sent(self):
        cmd = _conn((16, 2), otp="123456")._token_request_command("HASH")
        assert "otp" not in cmd

    @pytest.mark.parametrize("bad", ["", "abc", "  ", 123456, b"123456"])
    def test_code_without_digits_is_rejected(self, bad):
        with pytest.raises(ValueError):
            _conn(otp=bad)


class TestTwoStepReplies:
    @pytest.mark.asyncio
    async def test_challenge_raises_with_the_methods(self):
        conn = _conn()
        with pytest.raises(LoxoneTwoStepError) as err:
            await conn._websocket_event(_getjwt_reply(460, CHALLENGE))
        assert err.value.code == 460
        assert err.value.otp_required
        assert err.value.methods == ["totp"]
        assert err.value.length == 6
        assert conn._auth_failure is err.value

    @pytest.mark.asyncio
    async def test_client_too_old_raises(self):
        with pytest.raises(LoxoneTwoStepError) as err:
            await _conn()._websocket_event(_getjwt_reply(468, {"otp": {}}))
        assert err.value.code == 468
        assert not err.value.otp_required

    @pytest.mark.asyncio
    @pytest.mark.parametrize("code", [461, 462, 463, 464, 465, 466, 469, 470, 471, 472, 473])
    async def test_other_two_step_codes_raise(self, code):
        with pytest.raises(LoxoneTwoStepError) as err:
            await _conn()._websocket_event(_getjwt_reply(code, {"otp": {}}))
        assert err.value.code == code

    @pytest.mark.asyncio
    async def test_reply_without_details_still_raises(self):
        with pytest.raises(LoxoneTwoStepError) as err:
            await _conn()._websocket_event(_getjwt_reply(463, "Wrong code"))
        assert err.value.methods == []
        assert err.value.length is None

    @pytest.mark.asyncio
    async def test_error_is_final_for_the_supervisor(self):
        """``run()`` stops on ``LoxoneUnauthorisedError`` instead of retrying."""
        assert issubclass(LoxoneTwoStepError, LoxoneUnauthorisedError)

    @pytest.mark.asyncio
    async def test_error_text_names_the_code(self):
        with pytest.raises(LoxoneTwoStepError, match="460"):
            await _conn()._websocket_event(_getjwt_reply(460, CHALLENGE))


class _Http(_HttpSession):
    """A Miniserver that reports firmware 17.3.11.18."""

    def get(self, url, **kwargs):
        cm = super().get(url, **kwargs)
        if "apiKey" in url:
            from test_structure_over_websocket import _CM, _Response, _ll

            body = _ll(
                "dev/cfg/apiKey",
                json.dumps({"version": "17.3.11.18", "snr": "504F94AABBCC", "local": True}),
            )
            return _CM(_Response(body))
        return cm


def _two_step_miniserver(code="123456"):
    """getjwt: 460 without a code, 463 for a wrong one, a token for the right one."""

    def reply(command):
        match = re.search(r"[?&]otp=([0-9a-f]+)", command)
        if "method=totp" not in command:
            return 468, {"otp": {}}
        if match is None:
            return 460, CHALLENGE
        if match.group(1) != _otp_hash(code):
            return 463, {"otp": {"methods": ["totp"], "length": 6}}
        return None  # the fake's normal token reply

    return reply


@pytest.fixture
def ws(monkeypatch):
    created: list[FakeMiniserver] = []
    holder: dict = {}

    async def fake_connect(*args, **kwargs):
        ms = FakeMiniserver(
            holder["conn"], getjwt_reply=_two_step_miniserver(), close_after_scripted_getjwt=True
        )
        created.append(ms)
        return ms

    monkeypatch.setattr(conn_mod.wslib, "connect", fake_connect)
    holder["created"] = created
    return holder


def _real_conn(**kwargs) -> LoxoneConnection:
    return LoxoneConnection("192.0.2.1", "user", "password", port=8080, **kwargs)


class TestLogin:
    @pytest.mark.asyncio
    async def test_login_without_code_is_asked_for_one(self, ws):
        conn = _real_conn()
        ws["conn"] = conn
        with pytest.raises(LoxoneTwoStepError) as err:
            await conn.open(session=_Http(), connect_websocket=False)
        assert err.value.otp_required
        assert err.value.methods == ["totp"]
        assert err.value.length == 6
        # It asked once: a final error is not retried.
        assert len([c for c in ws["created"][0].sent if c.startswith("jdev/sys/getjwt/")]) == 1

    @pytest.mark.asyncio
    async def test_login_with_the_right_code_gets_a_token(self, ws):
        conn = _real_conn(otp="123 456")
        ws["conn"] = conn
        await conn.open(session=_Http(), connect_websocket=False)
        assert conn._token.token == "TOKEN"
        sent = [c for c in ws["created"][0].sent if c.startswith("jdev/sys/getjwt/")]
        assert len(sent) == 1
        assert sent[0].endswith(f"?method=totp&otp={_otp_hash('123456')}")

    @pytest.mark.asyncio
    async def test_login_with_a_wrong_code_reports_it(self, ws):
        conn = _real_conn(otp="000000")
        ws["conn"] = conn
        with pytest.raises(LoxoneTwoStepError) as err:
            await conn.open(session=_Http(), connect_websocket=False)
        assert err.value.code == 463
        assert not err.value.otp_required
