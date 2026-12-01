"""Remaining adverse schedules: writer retirement and terminal settlement."""
import asyncio
import pytest
import pyloxone_api.connection as mod
from test_guarded import rig, spin, Peer, state
from pyloxone_api.connection import MessageForQueue


async def test_retirement_preserves_pending_ordinary_join():
    async with rig(False) as (c,p,_):
        t=asyncio.create_task(c.send_websocket_command('guarded','On',is_current=lambda:True))
        joiner=None
        try:
            await spin(lambda:c._message_queue.qsize()==1)
            await c.send_websocket_command('ordinary','On')
            joiner=asyncio.create_task(c._message_queue.join())
            await asyncio.sleep(0)
            assert not joiner.done()
            c._retire_guarded_sends('test retirement')
            with pytest.raises(RuntimeError,match='not sent'): await t
            await asyncio.sleep(0)
            assert not joiner.done(), 'removing guarded work must not complete an ordinary Queue.join'
            assert c._message_queue.qsize()==1
            msg=c._message_queue.get_nowait()
            assert msg.command=='jdev/sps/io/ordinary/On' and msg.completion is None
            c._message_queue.task_done()
            await asyncio.wait_for(joiner,1)
        finally:
            t.cancel(); await asyncio.gather(t,return_exceptions=True)
            if joiner:
                joiner.cancel(); await asyncio.gather(joiner,return_exceptions=True)


async def test_close_during_connect(monkeypatch):
    async with rig(False) as (c,p,_):
        entered=asyncio.Event(); release=asyncio.Event(); fresh=Peer(c)
        async def connect(*args,**kw):
            entered.set(); await release.wait(); return fresh
        monkeypatch.setattr(mod.wslib,'connect',connect)
        t=asyncio.create_task(c._connect_websocket())
        try:
            await asyncio.wait_for(entered.wait(),1)
            await c.close()
            release.set()
            with pytest.raises(Exception): await asyncio.wait_for(t,1)
            assert c.connection is None and fresh.state==fresh.state.CLOSED
            assert p.attempts==fresh.attempts==[]
        finally:
            release.set(); t.cancel(); await asyncio.gather(t,return_exceptions=True)


async def test_consumer_spawn_failure():
    async with rig() as (c,p,_):
        spawn=c._spawn_task; calls=0
        def failing(coro,name):
            nonlocal calls
            calls+=1
            if calls==1: raise OSError('synthetic scheduling failure')
            return spawn(coro,name)
        c._spawn_task=failing
        with pytest.raises(OSError,match='synthetic scheduling failure'):
            await asyncio.wait_for(c.send_websocket_command('bad','On',is_current=lambda:True),1)
        assert p.attempts==[]
        assert await c.send_websocket_command('stable','On',is_current=lambda:True) is None
        assert p.completed==['jdev/sps/io/stable/On']
        await asyncio.wait_for(c._message_queue.join(),1)


async def test_cancel_on_successful_wire_return():
    async with rig() as (c,p,_):
        original=p.send; caller=None
        async def send(wire):
            await original(wire)
            caller.cancel()
        p.send=send
        caller=asyncio.create_task(c.send_websocket_command('device','On',is_current=lambda:True))
        try:
            with pytest.raises(asyncio.CancelledError): await caller
            assert p.completed==['jdev/sps/io/device/On']  # never claim an unsend
            with pytest.raises(RuntimeError): await c.send_websocket_command('later','On',is_current=lambda:True)
            assert p.attempts==['jdev/sps/io/device/On']
        finally:
            caller.cancel(); await asyncio.gather(caller,return_exceptions=True)


@pytest.mark.parametrize('stage',['queued','waiting','started'])
async def test_close_settles_active_guarded(stage):
    async with rig(stage!='queued') as (c,p,_):
        if stage=='waiting': await c._send_lock.acquire()
        if stage=='started': p.release.clear()
        before=state(c)
        t=asyncio.create_task(c.send_websocket_command('device','On',is_current=lambda:True))
        try:
            await spin(lambda: bool(c._message_queue.qsize()) if stage=='queued' else (bool(p.attempts) if stage=='started' else bool(c._tasks)))
            await asyncio.wait_for(c.close(),1)
            with pytest.raises(RuntimeError,match='uncertain' if stage=='started' else 'not sent'): await asyncio.wait_for(t,1)
            assert p.completed==[]
            if stage!='started': assert p.attempts==[] and state(c)==before
            else: assert p.attempts==['jdev/sps/io/device/On']
            assert not c._guarded_sends and not c._tasks
            await asyncio.wait_for(c._message_queue.join(),1)
        finally:
            if c._send_lock.locked(): c._send_lock.release()
            t.cancel(); await asyncio.gather(t,return_exceptions=True)
