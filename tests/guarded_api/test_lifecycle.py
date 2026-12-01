"""Real close/discard/reconnect boundaries; no live transport."""
import asyncio
import pytest
from test_guarded import rig, spin, state, Peer
import pyloxone_api.connection as mod
from pyloxone_api.connection import MessageForQueue


@pytest.mark.parametrize('phase',['queued','ownership'])
async def test_connection_replacement(monkeypatch,phase):
    async with rig(phase!='queued') as (c,p,_):
        if phase=='ownership': await c._send_lock.acquire()
        t=asyncio.create_task(c.send_websocket_command('old','obsolete',is_current=lambda:True))
        extra=None
        try:
            await spin(lambda:bool(c._message_queue.qsize()) if phase=='queued' else bool(c._tasks))
            replacement=Peer(c)
            c.connection=replacement  # An identity change alone must refuse admitted work.
            if phase=='ownership': c._send_lock.release()
            else: extra=asyncio.create_task(c._process_message())
            with pytest.raises(RuntimeError,match='not sent'): await asyncio.wait_for(t,1)
            assert p.attempts==replacement.attempts==[]
            assert await c.send_websocket_command('fresh','On',is_current=lambda:True) is None
            assert replacement.completed==['jdev/sps/io/fresh/On']
        finally:
            if c._send_lock.locked(): c._send_lock.release()
            if extra:
                extra.cancel(); await asyncio.gather(extra,return_exceptions=True)
            t.cancel(); await asyncio.gather(t,return_exceptions=True)


@pytest.mark.parametrize('action',['close','dead_discard','cancel_drain'])
async def test_close_discard(action):
    async with rig(False) as (c,p,_):
        before=state(c)
        t=asyncio.create_task(c.send_websocket_command('device','obsolete',is_current=lambda:True))
        try:
            await spin(lambda:c._message_queue.qsize()==1)
            if action=='close': await asyncio.wait_for(c.close(),7)
            elif action=='dead_discard':
                await p.close(); assert c._discard_queued_messages('dead transport')==1
            else:
                # Consumer cancelled at its first yield after taking an ordinary item.
                old=c._message_queue.get_nowait(); c._message_queue.task_done()
                c._message_queue.put_nowait(MessageForQueue('ordinary',False))
                c._message_queue.put_nowait(old)
                consumer=asyncio.create_task(c._process_message())
                await asyncio.sleep(0); consumer.cancel()
                await asyncio.gather(consumer,return_exceptions=True)
            with pytest.raises(RuntimeError,match='not sent'): await asyncio.wait_for(t,1)
            assert p.attempts==[] and state(c)==before
            await asyncio.wait_for(c._message_queue.join(),1)
            assert c._message_queue.empty()
        finally:
            t.cancel(); await asyncio.gather(t,return_exceptions=True)


@pytest.mark.parametrize('mode',['closed','unavailable','shutdown'])
async def test_admission_unavailable(mode):
    async with rig(False) as (c,p,_):
        if mode=='closed': c._closed=True
        if mode=='unavailable': c.connection=None
        if mode=='shutdown': c._shutdown_event.set()
        with pytest.raises(RuntimeError,match='not sent'):
            await asyncio.wait_for(c.send_websocket_command('device','On',is_current=lambda:True),0.1)
        assert c._message_queue.empty() and p.attempts==[]


async def test_fresh_setup_no_replay(monkeypatch):
    async with rig() as (c,p,_):
        p.failure=OSError('synthetic uncertain write')
        with pytest.raises(OSError): await c.send_websocket_command('old','uncertain',is_current=lambda:True)
        await c._safe_close()
        fresh=Peer(c)
        async def connect(*args,**kwargs): return fresh
        monkeypatch.setattr(mod.wslib,'connect',connect)
        assert await c._connect_websocket() is fresh
        fresh.salt=c._salt  # initial salt established by synthetic session bootstrap
        assert await c.send_websocket_command('fresh','On',is_current=lambda:True) is None
        assert fresh.completed==['jdev/sps/io/fresh/On'] and p.attempts==['jdev/sps/io/old/uncertain']
        assert c._message_queue.empty()


async def test_close_no_self_join():
    async with rig() as (c,p,_):
        close_task=c._spawn_task(c.close(),name='test.owned-close')
        await asyncio.wait_for(close_task,1)
        assert c.connection is None and c._closed


async def test_cancel_send_task_before_start():
    async with rig() as (c,p,_):
        original=c._spawn_task
        def spawn(coro,name):
            task=original(coro,name)
            task.cancel()
            return task
        c._spawn_task=spawn
        t=asyncio.create_task(c.send_websocket_command('device','never-started',is_current=lambda:True))
        try:
            with pytest.raises(asyncio.CancelledError): await asyncio.wait_for(t,1)
            assert p.attempts==[]
        finally:
            t.cancel(); await asyncio.gather(t,return_exceptions=True)
