"""Commands to several circuits of one control are sent with a gap.

A LightControllerV2 keeps only some of the commands that reach several of its
circuits at the same moment, so switching a whole room left some lights in
their old state. Only commands to the same control may wait for each other.
"""

from __future__ import annotations

import asyncio
import itertools
from typing import Self

import pytest

from pyloxone_api import connection as conn_mod
from pyloxone_api.connection import LoxoneConnection

GAP = 0.1


class _Session:
    """A connection with a running queue consumer that records its sends."""

    def __init__(self) -> None:
        self.conn = LoxoneConnection(
            host="192.0.2.1", username="user", password="password", port=8080
        )
        self.sent: list[tuple[str, float]] = []
        self.failing: set[str] = set()
        self.conn._send_text_command = self._send

    async def _send(self, command: str = "", encrypted: bool = False) -> None:
        path = command.removeprefix("jdev/sps/io/")
        self.sent.append((path, asyncio.get_running_loop().time()))
        if path in self.failing:
            raise ConnectionError("send failed")

    async def __aenter__(self) -> Self:
        self.worker = asyncio.create_task(self.conn._process_message())
        return self

    async def __aexit__(self, *exc) -> None:
        tasks = [self.worker, *self.conn._tasks]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def send(self, *commands: tuple[str, str]) -> None:
        for uuid, value in commands:
            await self.conn.send_websocket_command(uuid, value)

    async def wait_for(self, count: int) -> None:
        async with asyncio.timeout(5):
            while len(self.sent) < count:
                await asyncio.sleep(0.001)

    @property
    def paths(self) -> list[str]:
        return [path for path, _ in self.sent]


@pytest.fixture(autouse=True)
def _short_gap(monkeypatch):
    monkeypatch.setattr(conn_mod, "CONTROL_COMMAND_GAP", GAP)


async def test_circuits_of_one_control_are_sent_in_order_with_a_gap():
    async with _Session() as s:
        await s.send(("light", "x/0"), ("light/AI1", "on"), ("light/AI2", "on"))
        await s.wait_for(3)
    assert s.paths == ["light/x/0", "light/AI1/on", "light/AI2/on"]
    times = [at for _, at in s.sent]
    # The event loop may fire a timer one clock tick early.
    assert all(b - a >= GAP * 0.8 for a, b in itertools.pairwise(times))


async def test_other_controls_are_not_delayed(monkeypatch):
    monkeypatch.setattr(conn_mod, "CONTROL_COMMAND_GAP", 60)
    async with _Session() as s:
        await s.send(
            ("light/AI1", "on"),
            ("light/AI2", "on"),
            ("other/AI1", "on"),
            ("switch", "on"),
            ("switch", "off"),
        )
        await s.wait_for(4)
        assert s.paths == ["light/AI1/on", "other/AI1/on", "switch/on", "switch/off"]
        # The consumer did not wait: nothing is left in the queue.
        assert s.conn._message_queue.empty()


async def test_command_to_the_control_does_not_overtake_its_circuits():
    async with _Session() as s:
        await s.send(("light/AI1", "on"), ("light/AI2", "on"), ("light", "off"))
        await s.wait_for(3)
    assert s.paths == ["light/AI1/on", "light/AI2/on", "light/off"]


async def test_command_within_the_gap_after_the_last_one_waits():
    async with _Session() as s:
        await s.send(("light/AI1", "on"))
        await s.wait_for(1)
        await s.send(("light/AI2", "on"))
        await s.wait_for(2)
        assert s.sent[1][1] - s.sent[0][1] >= GAP * 0.8
        # Afterwards nothing is kept for the control.
        async with asyncio.timeout(5):
            while s.conn._paced_commands:
                await asyncio.sleep(0.01)


async def test_failed_command_does_not_stop_the_next_one(caplog):
    async with _Session() as s:
        s.failing.add("light/AI1/on")
        await s.send(("light/AI1", "on"), ("light/AI2", "on"))
        await s.wait_for(2)
    assert s.paths == ["light/AI1/on", "light/AI2/on"]
    assert "Sending a command to light failed: send failed" in caplog.text


async def test_close_sends_waiting_commands_first(monkeypatch):
    monkeypatch.setattr(LoxoneConnection, "is_connected", property(lambda s: True))
    async with _Session() as s:
        await s.send(*((f"light/AI{i}", "on") for i in range(3)))
        await s.wait_for(1)
        await s.conn.close()
        assert s.paths == [f"light/AI{i}/on" for i in range(3)]


async def test_commands_of_a_dead_connection_are_dropped():
    async with _Session() as s:
        await s.send(("light/AI1", "on"), ("light/AI2", "on"))
        await s.wait_for(1)
        await s.conn.close(_signal_shutdown=False)  # not connected
        assert s.conn._paced_commands == {}
        # The control is not blocked for the next session.
        await s.send(("light/AI3", "on"))
        await s.wait_for(2)
    assert s.paths == ["light/AI1/on", "light/AI3/on"]


async def test_discarding_queued_messages_includes_waiting_commands():
    async with _Session() as s:
        await s.send(("light/AI1", "on"), ("light/AI2", "on"), ("light/AI3", "on"))
        await s.wait_for(1)
        await asyncio.sleep(GAP / 10)
        assert s.conn._discard_queued_messages("test") == 2
        await asyncio.sleep(GAP * 1.5)
    assert s.paths == ["light/AI1/on"]
