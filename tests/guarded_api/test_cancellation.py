"""Cancellation/deadline adversaries through the public API."""
import asyncio
import pytest
from test_guarded import rig, spin, state


@pytest.mark.parametrize('phase',['queued','ownership'])
async def test_cancel_before_wire(phase):
    async with rig(phase!='queued') as (c,p,_):
        before=state(c)
        if phase=='ownership': await c._send_lock.acquire()
        t=asyncio.create_task(c.send_websocket_command('device','cancelled',is_current=lambda:True))
        extra=None
        try:
            await spin(lambda:c._message_queue.qsize()==1 if phase=='queued' else len(c._tasks)>0)
            t.cancel()
            with pytest.raises(asyncio.CancelledError): await t
            if phase=='ownership': c._send_lock.release()
            else: extra=asyncio.create_task(c._process_message())
            await spin(lambda:c._message_queue.empty() and all(x.done() for x in c._tasks))
            assert p.attempts==[] and state(c)==before
            assert await c.send_websocket_command('stable','On',is_current=lambda:True) is None
            assert p.completed==['jdev/sps/io/stable/On']
        finally:
            if c._send_lock.locked(): c._send_lock.release()
            if extra:
                extra.cancel(); await asyncio.gather(extra,return_exceptions=True)
            t.cancel(); await asyncio.gather(t,return_exceptions=True)


@pytest.mark.parametrize('phase',['queued','ownership','send'])
async def test_timeout_pending(monkeypatch,phase):
    async with rig(phase!='queued') as (c,p,_):
        loop=asyncio.get_running_loop(); clock=loop.time; offset=0
        monkeypatch.setattr(loop,'time',lambda:clock()+offset)
        before=state(c)
        if phase=='ownership': await c._send_lock.acquire()
        if phase=='send': p.release.clear()
        start=loop.time()
        t=asyncio.create_task(c.send_websocket_command('device','expired',is_current=lambda:True))
        extra=None
        try:
            await spin(lambda:c._message_queue.qsize()==1 if phase=='queued' else (bool(p.attempts) if phase=='send' else bool(c._tasks)))
            if phase=='queued':
                item=c._message_queue._queue[0]
                assert 14.9 <= item.deadline-start <= 15.1
            offset=16
            with pytest.raises(TimeoutError): await t
            if phase=='ownership': c._send_lock.release()
            if phase=='queued': extra=asyncio.create_task(c._process_message())
            p.release.set()
            await spin(lambda:c._message_queue.empty() and all(x.done() for x in c._tasks))
            if phase!='send': assert p.attempts==[] and state(c)==before
            else:
                assert p.attempts==['jdev/sps/io/device/expired']
                assert p.completed==[], 'timed-out attempt must not complete later'
                with pytest.raises(RuntimeError): await c.send_websocket_command('later','On',is_current=lambda:True)
        finally:
            if c._send_lock.locked(): c._send_lock.release()
            if extra:
                extra.cancel(); await asyncio.gather(extra,return_exceptions=True)
            t.cancel(); await asyncio.gather(t,return_exceptions=True)


@pytest.mark.parametrize('failure',['exception','cancel'])
async def test_ambiguous_send(failure):
    async with rig() as (c,p,_):
        p.release.clear()
        if failure=='exception': p.failure=OSError('synthetic send uncertainty')
        t=asyncio.create_task(c.send_websocket_command('device','uncertain',is_current=lambda:True))
        try:
            await spin(lambda:len(p.attempts)==1)
            if failure=='cancel': t.cancel()
            else: p.release.set()
            with pytest.raises(asyncio.CancelledError if failure=='cancel' else OSError): await t
            p.release.set(); p.failure=None
            await spin(lambda:all(x.done() for x in c._tasks))
            assert p.completed==[]
            with pytest.raises(RuntimeError): await c.send_websocket_command('later','On',is_current=lambda:True)
            with pytest.raises(Exception): await c._send_text_command('direct',encrypted=True)
            assert p.attempts==['jdev/sps/io/device/uncertain']
        finally:
            t.cancel(); await asyncio.gather(t,return_exceptions=True)
