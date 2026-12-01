"""Optional bounded send evidence, not acknowledgement or device-state proof.

Use one SendObserver(callback, context=opaque_non_secret_value) per command.
The callback(event, context) must be synchronous. Notifications are immutable,
ordered call_soon deliveries in the admission context, never collector execution
inside the crypto/send critical section. close() drops pending deliveries and
future notifications without cancelling or otherwise changing the command.
"""
import asyncio
import contextvars
from dataclasses import dataclass
import inspect
import re
import time


@dataclass(frozen=True, slots=True)
class SendObservation:
    stage: str
    monotonic: float
    exception_type: str | None = None


class SendObserver:
    """Per-command optional notification owner; no tasks, I/O or secret logging."""

    def __init__(self, callback, *, context=None):
        self._callback = callback
        self._context = context
        self._handles = set()
        self._closed = False

    @property
    def pending(self):
        return len(self._handles)

    def close(self):
        self._closed = True
        for handle in self._handles:
            handle.cancel()
        self._handles.clear()
        self._callback = None
        self._context = None

    def _admit(self):
        return _ObservedSend(self, contextvars.copy_context())

    def _schedule(self, event, context):
        if self._closed:
            return
        callback, opaque = self._callback, self._context
        def deliver():
            self._handles.discard(handle)
            if self._closed:
                return
            try:
                if not callable(callback) or inspect.iscoroutinefunction(callback):
                    return
                result = callback(event, opaque)
                if inspect.iscoroutine(result):
                    result.close()
                elif isinstance(result, asyncio.Future):
                    result.cancel()
            except BaseException:
                # Observation must not affect transport or expose exception text.
                pass
        handle = asyncio.get_running_loop().call_soon(deliver, context=context)
        self._handles.add(handle)


class _ObservedSend:
    def __init__(self, observer, context):
        self.observer = observer
        self.context = context
        self.finished = False
        self.attempted = False

    def emit(self, stage, exc=None):
        if self.finished:
            return
        if stage == 'send_attempt':
            self.attempted = True
        self.finished = stage != 'send_attempt'
        name = type(exc).__name__ if exc is not None else None
        if name is not None and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]{0,63}', name) is None:
            name = 'Exception'
        self.observer._schedule(SendObservation(stage, time.monotonic(), name), self.context)

    def failure(self, exc):
        self.emit('cancelled' if isinstance(exc, asyncio.CancelledError)
                  else 'timeout' if isinstance(exc, TimeoutError)
                  else 'refused' if isinstance(exc, RuntimeError) and not self.attempted
                  else 'error', exc)
