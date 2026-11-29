"""An empty password is allowed when a token is available.

A stored token logs in with ``authwithtoken`` and needs no password. The
password is only needed to request a new token, and that request is refused
locally when there is none.
"""

from __future__ import annotations

import pytest

from pyloxone_api.connection import LoxoneConnection


class _Store:
    def __init__(self, data=None) -> None:
        self.data = data
        self.saved: list = []

    def load(self):
        return self.data

    def save(self, token) -> None:
        self.saved.append(token)


def test_empty_password_is_accepted_with_token_store() -> None:
    conn = LoxoneConnection(
        host="192.0.2.1", username="user", password="", port=8080,
        token_store=_Store(),
    )
    assert conn.password == ""


def test_empty_password_without_token_or_store_is_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        LoxoneConnection(host="192.0.2.1", username="user", password="", port=8080)


def test_non_string_password_is_rejected() -> None:
    with pytest.raises(ValueError, match="must be a string"):
        LoxoneConnection(
            host="192.0.2.1", username="user", password=None, port=8080,
            token_store=_Store(),
        )
