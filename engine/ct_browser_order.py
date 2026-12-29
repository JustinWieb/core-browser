"""Input that arrives out of order, applied in order.

The panel sends pointer and key batches without waiting for the answer to the one before, so a
burst of typing or a drag is not paced by a full round trip per step. Requests that travel together
can arrive in any order, so each batch carries the name of its stream (one hold of control by one
panel) and its number in that stream, and this puts them back: batch N+1 waits for batch N.

A number that never arrives (a request lost on the way) is waited for briefly and then passed over,
so one lost batch costs a pause, not the session. A batch that turns up after it was passed over is
still applied, late: a key-up that never lands is a key held down for good.
"""
from __future__ import annotations

import asyncio
import re
from typing import Awaitable, Callable, TypeVar

T = TypeVar("T")
HOLE_WAIT_S = 0.4
STREAM = re.compile(r"^[a-z0-9-]{4,64}$")
MAX_SEQ = 1_000_000_000


def order_of(stream: object, seq: object) -> tuple[str, int] | None:
    """The stream and number a request names, or None when it names none (an older panel)."""
    if not isinstance(stream, str) or not STREAM.match(stream):
        return None
    if isinstance(seq, bool) or not isinstance(seq, int) or not 1 <= seq <= MAX_SEQ:
        return None
    return stream, seq


class InputOrder:
    """One conversation's input: one batch at a time, numbered batches in their order."""

    def __init__(self) -> None:
        self.stream = ""
        self.next = 1
        self._past: list[str] = []  # streams that have been replaced; their stragglers never wait
        self._moved = asyncio.Condition()
        self._applying = asyncio.Lock()

    async def run(self, order: tuple[str, int] | None, apply: Callable[[], Awaitable[T]]) -> T:
        if order is None:
            async with self._applying:
                return await apply()
        stream, seq = order
        async with self._moved:
            if stream != self.stream and stream not in self._past:
                if self.stream:
                    self._past = [*self._past[-7:], self.stream]
                self.stream, self.next = stream, 1
                self._moved.notify_all()
            if stream == self.stream and seq > self.next:
                try:
                    await asyncio.wait_for(
                        self._moved.wait_for(lambda: stream != self.stream or seq <= self.next), HOLE_WAIT_S)
                except asyncio.TimeoutError:
                    pass  # the missing batch is passed over
        async with self._applying:
            try:
                return await apply()
            finally:
                async with self._moved:
                    if stream == self.stream and seq >= self.next:
                        self.next = seq + 1
                    self._moved.notify_all()
