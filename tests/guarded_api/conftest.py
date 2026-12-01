"""Surface lost exceptions, leaked tasks and async/resource warnings."""
import asyncio
import gc
import pytest_asyncio

@pytest_asyncio.fixture(autouse=True)
async def async_safety(recwarn):
    loop=asyncio.get_running_loop(); previous=loop.get_exception_handler(); contexts=[]
    initial=asyncio.all_tasks()
    loop.set_exception_handler(lambda _loop, context: contexts.append(context))
    try:
        yield
        gc.collect()
        await asyncio.sleep(0)
        pending=asyncio.all_tasks()-initial-{asyncio.current_task()}
        assert not pending, [(t.get_name(),str(t.get_coro())) for t in pending]
        assert not contexts, [c.get('message') for c in contexts]
        assert not [w for w in recwarn if issubclass(w.category,(RuntimeWarning,ResourceWarning))], list(recwarn)
    finally:
        loop.set_exception_handler(previous)
