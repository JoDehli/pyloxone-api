"""The public key pin survives a token reset.

A reset stores an empty token, but the pin belongs to the Miniserver, not
to the token. It must still be read when the connection starts.
"""

from __future__ import annotations

from pyloxone_api.connection import LoxoneConnection
from pyloxone_api.token_store import make_binding

PIN = "sha256:" + "ab" * 32


class _Store:
    def __init__(self, data=None) -> None:
        self.data = data

    def load(self):
        return self.data

    def save(self, token) -> None:
        self.data = token


def test_pin_is_read_from_store_with_empty_token() -> None:
    probe = LoxoneConnection(
        host="192.0.2.1", username="user", password="pw", port=8080
    )
    binding = make_binding(probe.url, probe.port, probe.username)
    store = _Store(
        {
            "token": "",
            "valid_until": "",
            "hash_alg": "",
            "binding": binding,
            "public_key_pin": PIN,
        }
    )

    conn = LoxoneConnection(
        host="192.0.2.1", username="user", password="pw", port=8080,
        token_store=store,
    )

    assert conn.public_key_pin == PIN
