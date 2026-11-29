"""Live check of the public key pin against a real Miniserver (read-only).

Skipped unless both are true:

- the test is run with ``-m online``, and
- the environment variable ``PYLOXONE_LIVE=1`` is set.

Steps: learn the pin on a first connect, connect again with that pin, and
connect with a wrong pin, which must be refused. Only the HTTP bootstrap
runs (``connect_websocket=False``); nothing is switched on the device and
nothing is written to disk. Credentials come from the environment or from
``.env.live`` (see ``tests/live_config.py``) and are never printed.
"""

from __future__ import annotations

import os

import pytest

from live_config import host_and_port, load_live_settings

live = pytest.mark.skipif(
    os.environ.get("PYLOXONE_LIVE") != "1",
    reason="live device test: set PYLOXONE_LIVE=1 and run with -m online",
)


@pytest.mark.online
@live
@pytest.mark.asyncio
async def test_device_pin_is_learned_kept_and_enforced():
    from pyloxone_api.connection import LoxoneConnection
    from pyloxone_api.exceptions import LoxonePublicKeyMismatchError

    env, problem = load_live_settings()
    if env is None:
        pytest.skip(problem)

    host, port = host_and_port(env["PYLOXONE_TEST_HOST"])

    def make(pin: str | None = None) -> LoxoneConnection:
        return LoxoneConnection(
            host,
            env["PYLOXONE_TEST_USER"],
            env["PYLOXONE_TEST_PASSWORD"],
            port=port,
            public_key_pin=pin,
        )

    first = make()
    await first.open(connect_websocket=False)
    pin = first.public_key_pin
    await first.close()
    assert pin is not None

    second = make(pin)
    await second.open(connect_websocket=False)
    await second.close()

    wrong = make("sha256:" + "0" * 64)
    with pytest.raises(LoxonePublicKeyMismatchError):
        await wrong.open(connect_websocket=False)
