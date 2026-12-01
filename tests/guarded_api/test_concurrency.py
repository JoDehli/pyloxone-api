"""Cross-path crypto and receiver independence, plus isolated refusals."""
import asyncio
import hashlib
import hmac
import json
import struct
from collections import Counter
from types import SimpleNamespace
import pytest
from Crypto.Cipher import AES
import pyloxone_api.connection as mod
from pyloxone_api.message import TextMessage
from test_guarded import rig, spin, state, Peer


@pytest.mark.parametrize('hash_alg',['SHA1','SHA256'])
async def test_mixed_concurrency_crypto(monkeypatch,hash_alg):
    async with rig() as (c,p,_):
        monkeypatch.setattr(mod,'SALT_MAX_USE_COUNT',2)
        c._salt_used_count=2
        c._visual_hash=SimpleNamespace(salt='synthetic-visual-salt',key='ab'*16,hash_alg=hash_alg)
        digest=hashlib.sha1 if hash_alg=='SHA1' else hashlib.sha256
        expected_hash=hmac.new(bytes.fromhex('ab'*16),digest(b'1234:synthetic-visual-salt').hexdigest().upper().encode(),digest).hexdigest()
        await c._send_lock.acquire()
        guarded=[asyncio.create_task(c.send_websocket_command('guarded',i,is_current=lambda:True)) for i in range(5)]
        direct=[asyncio.create_task(c._send_text_command('direct/'+str(i),encrypted=True)) for i in range(5)]
        try:
            for i in range(5): await c.send_websocket_command('ordinary',i,is_current=None)
            await c.send_secured_websocket_command('secured','On','1234')
            # Actual getvisusalt handler must release the real queued secured record.
            await c._websocket_event(TextMessage(json.dumps({'LL':{'control':'jdev/sys/getvisusalt/synthetic','code':'200','value':{'key':'ab'*16,'salt':'synthetic-visual-salt','hashAlg':hash_alg}}})))
            await spin(lambda:len(c._tasks)>=5)
            assert p.attempts==[]
            c._send_lock.release()
            await asyncio.wait_for(asyncio.gather(*guarded,*direct),1)
            await spin(lambda:len(p.completed)==17)
            expected=([f'jdev/sps/io/guarded/{i}' for i in range(5)]+[f'jdev/sps/io/ordinary/{i}' for i in range(5)]+[f'direct/{i}' for i in range(5)]+['jdev/sys/getvisusalt/synthetic',f'jdev/sps/ios/{expected_hash}/secured/On'])
            assert Counter(p.completed)==Counter(expected)
            assert p.attempts==p.completed and len(p.wire)==17 and p.salt==c._salt
            assert not c._secured_queue
        finally:
            if c._send_lock.locked(): c._send_lock.release()
            for t in guarded+direct: t.cancel()
            await asyncio.gather(*guarded,*direct,return_exceptions=True)


async def test_isolated_failure(monkeypatch):
    async with rig() as (c,p,_):
        current=True
        await c._send_lock.acquire()
        good=asyncio.create_task(c.send_websocket_command('good','On',is_current=lambda:True))
        stale=asyncio.create_task(c.send_websocket_command('stale','On',is_current=lambda:current))
        cancelled=asyncio.create_task(c.send_websocket_command('cancelled','On',is_current=lambda:True))
        try:
            await c.send_websocket_command('ordinary','On')
            await spin(lambda:len(c._tasks)>=4)
            current=False; cancelled.cancel()
            with pytest.raises(asyncio.CancelledError): await cancelled
            c._send_lock.release()
            with pytest.raises(RuntimeError,match='not sent'): await stale
            assert await good is None
            await spin(lambda:all(t.done() for t in c._tasks))
            assert Counter(p.completed)==Counter(['jdev/sps/io/good/On','jdev/sps/io/ordinary/On'])
            assert p.attempts==p.completed
            await asyncio.wait_for(c._message_queue.join(),1)
        finally:
            if c._send_lock.locked(): c._send_lock.release()
            for t in (good,stale,cancelled): t.cancel()
            await asyncio.gather(good,stale,cancelled,return_exceptions=True)


async def test_receiver_independent_of_send_ownership():
    async with rig() as (c,p,_):
        p.release.clear()
        t=asyncio.create_task(c.send_websocket_command('held','On',is_current=lambda:True))
        receiver=None
        try:
            await spin(lambda:len(p.attempts)==1)
            assert c._send_lock.locked()
            body=json.dumps({'LL':{'control':'jdev/sps/io/other','value':'OK','code':'200'}}).encode()
            class Incoming:
                state=p.state
                def __aiter__(self):
                    async def frames():
                        yield struct.pack('<BBBBI',3,0,0,0,len(body)); yield body
                        await asyncio.Event().wait()
                    return frames()
            observed=[]
            receiver=asyncio.create_task(c._do_start_listening(observed.append,Incoming()))
            await spin(lambda:bool(observed))
            assert len(observed)==1 and observed[0]['control']=='jdev/sps/io/other'
            assert not t.done() and c._send_lock.locked()
            p.release.set(); assert await t is None
        finally:
            if receiver:
                receiver.cancel(); await asyncio.gather(receiver,return_exceptions=True)
            t.cancel(); await asyncio.gather(t,return_exceptions=True)


@pytest.mark.parametrize('revoke',['guard','deadline'])
async def test_final_check_after_actual_aes_encrypt(monkeypatch,revoke):
    async with rig() as (c,p,_):
        current=True; offset=0; loop=asyncio.get_running_loop(); clock=loop.time
        monkeypatch.setattr(loop,'time',lambda:clock()+offset)
        c._salt_used_count=mod.SALT_MAX_USE_COUNT
        before=state(c); prepared=[]
        class Cipher:
            def __init__(self,actual): self.actual=actual
            def encrypt(self,data):
                nonlocal current,offset
                result=self.actual.encrypt(data)
                prepared.append(result)
                if revoke=='guard': current=False
                else: offset=16
                return result
        class Crypto:
            MODE_CBC=AES.MODE_CBC
            @staticmethod
            def new(*a,**kw): return Cipher(AES.new(*a,**kw))
        monkeypatch.setattr(mod,'AES',Crypto)
        with pytest.raises(TimeoutError if revoke=='deadline' else RuntimeError):
            await c.send_websocket_command('obsolete','On',is_current=lambda:current)
        assert len(prepared)==1 and prepared[0] and state(c)==before and p.attempts==[]
        monkeypatch.setattr(mod,'AES',AES)
        assert await c.send_websocket_command('fresh','On',is_current=lambda:True) is None
        assert p.completed==['jdev/sps/io/fresh/On']
