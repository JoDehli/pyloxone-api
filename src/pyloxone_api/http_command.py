"""Pure helpers for ``http_command`` and ``get_file`` (no IO, no state).

The request follows "Command Encryption: Step-by-step Guide HTTP Requests" of
the spec "Communicating with the Miniserver". Error messages never quote a
reply: the Miniserver may repeat the command, and with it the token hash.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from base64 import b64encode
from typing import Any

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from .const import AES_KEY_SIZE, CMD_ENCRYPT_CMD, IV_BYTES, SALT_BYTES
from .exceptions import LoxoneCommandError, LoxoneRequestError

_HEX_KEY = re.compile(r"(?:[0-9a-fA-F]{2})+")
# The names of icons in the structure file: one file in one of the two icon
# folders, or a uuid (as in the spec "Communicating with the Miniserver").
_ICON_PATH = re.compile(
    r"Icons(?:Filled)?/[^/\\\x00-\x1f\x7f.][^/\\\x00-\x1f\x7f]*"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{16}(?:\.(?:svg|png))?"
)


def encode_command(command: str) -> str:
    """Percent-encode a command (UTF-8), keeping its separators.

    ``?``, ``&``, ``#`` and zero bytes are encoded, so a command cannot change
    the login arguments that follow it.
    """
    return urllib.parse.quote(command, safe="/,;:=@!$'()*")


def encrypt_command(command: str, public_key: str) -> str:
    """Return the path that carries ``command`` encrypted.

    Key, iv and salt are new for every call and independent of the websocket.
    Only the request is encrypted (``enc``), not the reply (``fenc``).
    """
    aes_key = get_random_bytes(AES_KEY_SIZE)
    iv = get_random_bytes(IV_BYTES)
    plain = f"salt/{get_random_bytes(SALT_BYTES).hex()}/{command}".encode()
    # Zero byte padding as in the spec, but at least one byte: the Miniserver
    # needs the text terminated, which the spec does not mention.
    plain += b"\0" * (16 - len(plain) % 16)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv).encrypt(plain)
    session_key = PKCS1_v1_5.new(RSA.import_key(public_key)).encrypt(
        f"{aes_key.hex()}:{iv.hex()}".encode()
    )
    return (
        f"/{CMD_ENCRYPT_CMD}{_encode_component(cipher)}"
        f"?sk={_encode_component(session_key)}"
    )


def _encode_component(data: bytes) -> str:
    return urllib.parse.quote(b64encode(data).decode(), safe="")


def parse_key(status: int, body: bytes) -> str:
    """The hex key from the reply to ``getkey``."""
    key = parse_reply(status, body)
    if not isinstance(key, str) or not _HEX_KEY.fullmatch(key):
        raise LoxoneRequestError("The Miniserver sent no usable key")
    return key


def parse_reply(status: int, body: bytes) -> Any:
    """The value of a reply; see ``LoxoneConnection.http_command``.

    Errors can be reported as HTTP status or as code in the LL envelope.
    """
    if status != 200:
        raise _command_error(status)
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise LoxoneRequestError("The reply is not valid UTF-8")

    data = _json_or_text(text)
    if not (isinstance(data, dict) and "LL" in data):
        # Some commands answer with the bare value (e.g. ``gethistory``).
        return data

    envelope = data["LL"] if isinstance(data["LL"], dict) else {}
    # The Miniserver uses both spellings.
    code = str(envelope.get("code", envelope.get("Code", "")))
    if not (code.isascii() and code.isdigit()):
        raise LoxoneRequestError("The reply has no valid code")
    if int(code) != 200:
        raise _command_error(int(code))
    if "value" not in envelope:
        raise LoxoneRequestError("The reply has no value")
    value = envelope["value"]
    if isinstance(value, str):
        return _json_or_text(value)
    return value if isinstance(value, (dict, list)) else json.dumps(value)


def is_icon_path(path: Any) -> bool:
    """Whether ``path`` names an icon, and not a command or another file."""
    return isinstance(path, str) and _ICON_PATH.fullmatch(path) is not None


def parse_file(status: int, body: bytes) -> bytes:
    """The content of a file; see ``LoxoneConnection.get_file``."""
    if status != 200:
        raise _command_error(status)
    if not body or body.lstrip()[:1] == b"{":
        # No picture starts like this. An LL envelope with an error code
        # raises that code.
        parse_reply(status, body)
        raise LoxoneRequestError("The reply is not a file")
    return body


def _json_or_text(text: str) -> Any:
    """Parse a JSON object or list; return any other text unchanged."""
    if text.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(text, strict=False)
        except json.JSONDecodeError:
            pass
    return text


def _command_error(code: int) -> LoxoneCommandError:
    return LoxoneCommandError(code, "HTTP command refused by the Miniserver")
