"""Live check of the structure file cache against a real Miniserver (read-only).

Skipped unless both are true:

- the test is run with ``-m online``, and
- the environment variable ``PYLOXONE_LIVE=1`` is set.

Steps: connect without a cached file, which must download and save it, then
connect again with the saved file, which must skip the download. That only
works if ``jdev/sps/LoxAPPversion3`` equals ``lastModified`` on the device.

Only logins and reads are sent; nothing is switched on the device, no
``killtoken`` is sent and nothing is written to disk. Each connect issues a
token, as usual. Credentials come from the environment or from ``.env.live``
(see ``tests/live_config.py``). Neither they nor the file are printed.
"""

from __future__ import annotations

import json
import os
import re

import pytest
from live_config import host_and_port, load_live_settings

live = pytest.mark.skipif(
    os.environ.get("PYLOXONE_LIVE") != "1",
    reason="live device test: set PYLOXONE_LIVE=1 and run with -m online",
)

VERSION = "jdev/sps/LoxAPPversion3"
DOWNLOAD = "data/LoxAPP3.json"


class _MemoryCache:
    """Keeps the file as JSON text, like a cache on disk would."""

    def __init__(self) -> None:
        self.text: str | None = None
        self.saves = 0

    def load(self):
        return None if self.text is None else json.loads(self.text)

    def save(self, structure) -> None:
        self.text = json.dumps(structure)
        self.saves += 1


@pytest.mark.online
@live
@pytest.mark.asyncio
async def test_device_unchanged_structure_file_is_not_downloaded_again(monkeypatch):
    from pyloxone_api import connection as conn_mod
    from pyloxone_api.connection import LoxoneConnection

    env, problem = load_live_settings()
    if env is None:
        pytest.skip(problem)
    host, port = host_and_port(env["PYLOXONE_TEST_HOST"])
    cache = _MemoryCache()

    # The shape of the version reply, digits masked: explains a mismatch.
    shapes: list[tuple[int, str]] = []

    class _Reply(conn_mod.LLResponse):
        def __init__(self, response):
            super().__init__(response)
            if self.control.endswith("LoxAPPversion3"):
                shapes.append((self.code, re.sub(r"\d", "9", self.value)))

    monkeypatch.setattr(conn_mod, "LLResponse", _Reply)

    async def connect() -> tuple[list[str], dict]:
        conn = LoxoneConnection(
            host,
            env["PYLOXONE_TEST_USER"],
            env["PYLOXONE_TEST_PASSWORD"],
            port=port,
            structure_cache=cache,
        )
        sent: list[str] = []
        original = conn._send_text_command

        async def record(command, *args, **kwargs):
            # Only these two: other commands contain keys or hashes.
            if command in (VERSION, DOWNLOAD):
                sent.append(command)
            return await original(command, *args, **kwargs)

        conn._send_text_command = record
        try:
            await conn.open(connect_websocket=False)
            return sent, conn.structure_file
        finally:
            await conn.close()

    first_sent, first = await connect()
    assert first_sent == [DOWNLOAD]
    assert cache.saves == 1

    second_sent, second = await connect()
    expected = re.sub(r"\d", "9", str(first.get("lastModified")))
    assert second_sent == [VERSION], (
        f"sent {second_sent}; version replies {shapes}, lastModified like {expected!r}"
    )
    assert cache.saves == 1
    # A bool, so that a failure does not print the file.
    same = second == first
    assert same, "the cached file differs from the downloaded one"
