"""Additional public API boundary/epoch and compatibility controls."""
import asyncio
import inspect
import pytest
import pyloxone_api.connection as mod
from pyloxone_api.connection import MessageForQueue
from pyloxone_api.exceptions import LoxoneConnectionClosedOk
from websockets.exceptions import ConnectionClosedOK
from websockets.frames import Close
from test_guarded import rig, spin, Peer, state


async def test_guarded_queue_full():
    async with rig(False) as (c,p,_):
        for i in range(1000): c._message_queue.put_nowait(MessageForQueue(str(i),False))
        with pytest.raises(RuntimeError,match='Message queue is full'):
            await c.send_websocket_command('full','On',is_current=lambda:True)
        assert c._message_queue.qsize()==1000 and not c._guarded_sends and not p.attempts


async def test_coroutine_object_guard_closed():
    async def callback(): return True
    guard=callback()
    async with rig(False) as (c,p,_):
        with pytest.raises(RuntimeError,match='not sent'):
            await c.send_websocket_command('bad','On',is_current=guard)
        assert inspect.getcoroutinestate(guard)==inspect.CORO_CLOSED
        assert not c._message_queue.qsize() and p.attempts==[]


async def test_admitted_epoch_not_revived_by_same_socket_reconnect(monkeypatch):
    async with rig(False) as (c,p,_):
        t=asyncio.create_task(c.send_websocket_command('old','obsolete',is_current=lambda:True))
        extra=None
        try:
            await spin(lambda:c._message_queue.qsize()==1)
            async def connect(*a,**kw): return p
            monkeypatch.setattr(mod.wslib,'connect',connect)
            assert await c._connect_websocket() is p
            p.salt=c._salt
            with pytest.raises(RuntimeError,match='not sent'): await asyncio.wait_for(t,1)
            assert not p.attempts and not c._message_queue.qsize()
            extra=asyncio.create_task(c._process_message())
            assert await c.send_websocket_command('fresh','On',is_current=lambda:True) is None
            assert p.completed==['jdev/sps/io/fresh/On'] and not c._reconnect_event.is_set()
        finally:
            if extra:
                extra.cancel(); await asyncio.gather(extra,return_exceptions=True)
            t.cancel(); await asyncio.gather(t,return_exceptions=True)


async def test_transport_closed_ok_convention():
    async with rig() as (c,p,_):
        p.failure=ConnectionClosedOK(Close(1000,''),Close(1000,''),True)
        with pytest.raises(LoxoneConnectionClosedOk):
            await c.send_websocket_command('device','On',is_current=lambda:True)
        assert p.attempts==['jdev/sps/io/device/On'] and not p.completed
        with pytest.raises(RuntimeError,match='not sent'):
            await c.send_websocket_command('later','On',is_current=lambda:True)


async def test_repeated_consumer_yield_cancel_accounts_once():
    for _ in range(5):
        async with rig(False) as (c,p,_):
            t=asyncio.create_task(c.send_websocket_command('device','On',is_current=lambda:True))
            try:
                await spin(lambda:c._message_queue.qsize()==1)
                consumer=asyncio.create_task(c._process_message())
                await asyncio.sleep(0)
                consumer.cancel(); await asyncio.gather(consumer,return_exceptions=True)
                with pytest.raises(asyncio.CancelledError): await t
                await asyncio.wait_for(c._message_queue.join(),1)
                assert p.attempts==[]
            finally:
                t.cancel(); await asyncio.gather(t,return_exceptions=True)
