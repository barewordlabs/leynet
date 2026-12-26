"""First-class Python `asyncio` API for LeyNet (`async with`, `async for`, cancellation-safe)."""

from __future__ import annotations

import asyncio
import collections
import contextvars
import math
import os
import queue
import threading
from typing import Any, AsyncIterator, Callable, Sequence

from ._native import validate_u32
from .advanced import (
    Approval,
    Group,
    RecoveryWatch,
    Subscriber,
    Topic,
    TopicEntry,
    TransferControl,
    Transport,
)
from .callbacks import Extensions, KeyStore, NetworkIo
from .channels import (
    Call,
    Channel,
    Delivery,
    Events,
    Listener,
    Priority,
    Service,
    TransferReceipt,
)
from .errors import LeyNetError, Status
from .network import Access, DeploymentProfile, KeyProtection, Lifecycle, Network, Peer


# How long one wait inside the library lasts. Closing a handle waits for it.
_SLICE_MS = 1000
# How long an iterator waits before it asks again. Silence does not end it.
_QUIET_MS = 30000
_IDLE_THREAD_S = 10.0


class _Threads:
    """One thread for each call that waits.

    The default executor of asyncio has only a few threads. A few channels that
    wait for messages would take them all, and nothing else could go on.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._idle: list[queue.SimpleQueue[Callable[[], None]]] = []

    def submit(self, job: Callable[[], None]) -> None:
        with self._lock:
            slot = self._idle.pop() if self._idle else None
        if slot is None:
            slot = queue.SimpleQueue()
            threading.Thread(target=self._work, args=(slot,), name="leynet", daemon=True).start()
        slot.put(job)

    def _work(self, slot: queue.SimpleQueue[Callable[[], None]]) -> None:
        while True:
            try:
                job = slot.get(timeout=_IDLE_THREAD_S)
            except queue.Empty:
                with self._lock:
                    if slot in self._idle:
                        self._idle.remove(slot)
                        return
                # Somebody just took this thread. The job is on its way.
                continue
            job()
            del job
            with self._lock:
                self._idle.append(slot)


_threads = _Threads()


def _start(call: Callable[..., Any], *args: Any, **kwargs: Any) -> asyncio.Future[Any]:
    loop = asyncio.get_running_loop()
    future: asyncio.Future[Any] = loop.create_future()
    context = contextvars.copy_context()

    def finish(result: Any, error: BaseException | None) -> None:
        if future.cancelled():
            return
        if error is None:
            future.set_result(result)
        else:
            future.set_exception(error)

    def job() -> None:
        result, error = None, None
        try:
            result = context.run(call, *args, **kwargs)
        except BaseException as caught:  # noqa: BLE001 - it belongs to the caller
            error = caught
        try:
            loop.call_soon_threadsafe(finish, result, error)
        except RuntimeError:
            pass  # The event loop ended first.

    _threads.submit(job)
    return future


async def _run(call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    return await _start(call, *args, **kwargs)


async def _settle(*futures: asyncio.Future[Any]) -> None:
    """Wait for all of them, however often the task is cancelled meanwhile."""
    while waiting := {future for future in futures if not future.done()}:
        try:
            await asyncio.wait(waiting)
        except asyncio.CancelledError:
            pass  # The caller raises the first one.
    for future in futures:
        future.exception()  # Nobody else asks for it.


class _Waiter:
    """Waits for the next message, call or event, and never loses one.

    A thread that waits cannot be stopped. If its caller is cancelled, for
    example by :func:`asyncio.wait_for`, what still arrives is for the next one.
    """

    def __init__(self, call: Callable[[int], Any]) -> None:
        self._call = call
        self._late: collections.deque[asyncio.Future[Any]] = collections.deque()

    async def next(self, timeout_ms: int) -> Any:
        validate_u32(timeout_ms, "timeout_ms")
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout_ms / 1000
        while True:
            left = max(0.0, end - loop.time())
            late = bool(self._late)
            if late:
                future = self._late.popleft()
                if future.get_loop() is not loop and not future.done():
                    continue  # Its event loop is gone.
            else:
                future = _start(self._call, min(_SLICE_MS, math.ceil(left * 1000)))
            if not future.done():
                try:
                    await asyncio.wait({future}, timeout=left if late else None)
                except asyncio.CancelledError:
                    # Perhaps nobody asks for its result any more.
                    future.add_done_callback(lambda late: late.exception())
                    self._late.append(future)
                    raise
            if not future.done():
                self._late.appendleft(future)
                raise LeyNetError(Status.TIMEOUT, "timeout", "Nothing arrived in time.")
            try:
                return future.result()
            except LeyNetError as error:
                if error.status != Status.TIMEOUT or loop.time() >= end:
                    raise

    async def forever(self) -> Any:
        """Like :meth:`next`, however long it stays quiet."""
        while True:
            try:
                return await self.next(_QUIET_MS)
            except LeyNetError as error:
                if error.status != Status.TIMEOUT:
                    raise


class AsyncChannel:
    """Async wrapper over :class:`leynet.Channel`."""

    def __init__(self, inner: Channel) -> None:
        self._inner = inner
        self._messages = _Waiter(inner.receive)

    @property
    def sync(self) -> Channel:
        return self._inner

    @property
    def peer_id(self) -> str:
        return self._inner.peer_id

    async def __aenter__(self) -> AsyncChannel:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def send(
        self,
        data: bytes | bytearray | memoryview,
        *,
        stream: int = 1,
        timeout_ms: int = 0,
    ) -> None:
        await _run(self._inner.send, data, stream=stream, timeout_ms=timeout_ms)

    async def queue(
        self,
        data: bytes | bytearray | memoryview,
        *,
        stream: int = 1,
    ) -> None:
        await _run(self._inner.queue, data, stream=stream)

    async def flush(self, timeout_ms: int = 0) -> None:
        await _run(self._inner.flush, timeout_ms)

    async def receive(self, timeout_ms: int = 30000) -> tuple[int, bytes]:
        return await self._messages.next(timeout_ms)

    async def stats(self) -> dict[str, Any]:
        return await _run(self._inner.stats)

    async def aclose(self) -> None:
        await _run(self._inner.close)

    def __aiter__(self) -> AsyncIterator[tuple[int, bytes]]:
        return self._iter_messages()

    async def _iter_messages(self) -> AsyncIterator[tuple[int, bytes]]:
        while True:
            try:
                yield await self._messages.forever()
            except LeyNetError as err:
                if err.status in (Status.STATE, Status.CANCELLED, Status.EMPTY):
                    return
                raise


class AsyncListener:
    """Async wrapper over :class:`leynet.Listener`."""

    def __init__(self, inner: Listener) -> None:
        self._inner = inner
        self._channels = _Waiter(lambda ms: inner.accept(wait=True, timeout_ms=ms))

    @property
    def sync(self) -> Listener:
        return self._inner

    async def __aenter__(self) -> AsyncListener:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def accept(self, *, wait: bool = True, timeout_ms: int = 30000) -> AsyncChannel:
        if wait:
            return AsyncChannel(await self._channels.next(timeout_ms))
        return AsyncChannel(
            await _run(self._inner.accept, wait=False, timeout_ms=timeout_ms)
        )

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncCall:
    """Async wrapper over :class:`leynet.Call` with `async for` reply streaming and cancellation."""

    def __init__(self, inner: Call) -> None:
        self._inner = inner

    @property
    def sync(self) -> Call:
        return self._inner

    async def __aenter__(self) -> AsyncCall:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self._iter_chunks()

    async def _iter_chunks(self) -> AsyncIterator[bytes]:
        while True:
            chunk = await self.next()
            if chunk is None:
                return
            yield chunk

    async def caller(self) -> str:
        return await _run(self._inner.caller)

    async def next(self) -> bytes | None:
        try:
            return await _run(self._inner.next)
        except asyncio.CancelledError:
            self._inner.cancel()
            raise

    async def reply(self, data: bytes | bytearray | memoryview = b"", *, finish: bool = False) -> None:
        await _run(self._inner.reply, data, finish=finish)

    async def finish(self) -> None:
        await _run(self._inner.finish)

    def cancel(self) -> None:
        self._inner.cancel()

    async def begin(self, directory: str | os.PathLike[str]) -> tuple[bytes, bytes] | None:
        return await _run(self._inner.begin, directory)

    async def commit(self, state: bytes | bytearray | memoryview) -> None:
        await _run(self._inner.commit, state)

    async def apply(
        self,
        directory: str | os.PathLike[str],
        reducer: Callable[[bytes, bytes], bytes | bytearray | memoryview],
    ) -> bool:
        return await _run(self._inner.apply, directory, reducer)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncService:
    """Async wrapper over :class:`leynet.Service`."""

    def __init__(self, inner: Service) -> None:
        self._inner = inner
        self._calls = _Waiter(inner.accept)

    @property
    def sync(self) -> Service:
        return self._inner

    async def __aenter__(self) -> AsyncService:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def call(
        self,
        data: bytes | bytearray | memoryview,
        *,
        timeout_ms: int = 30000,
    ) -> AsyncCall:
        return AsyncCall(await _run(self._inner.call, data, timeout_ms=timeout_ms))

    async def accept(self, timeout_ms: int = 30000) -> AsyncCall:
        return AsyncCall(await self._calls.next(timeout_ms))

    async def submit(
        self,
        writer: str,
        data: bytes | bytearray | memoryview,
        *,
        timeout_ms: int = 30000,
    ) -> dict[str, Any]:
        return await _run(self._inner.submit, writer, data, timeout_ms=timeout_ms)

    async def commit(
        self,
        sequence: int,
        data: bytes | bytearray | memoryview,
        *,
        timeout_ms: int = 30000,
    ) -> dict[str, Any]:
        return await _run(self._inner.commit, sequence, data, timeout_ms=timeout_ms)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncEvents:
    """Async wrapper over :class:`leynet.Events` supporting `async for` iteration."""

    def __init__(self, inner: Events) -> None:
        self._inner = inner
        self._events = _Waiter(inner.next)

    @property
    def sync(self) -> Events:
        return self._inner

    async def __aenter__(self) -> AsyncEvents:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    def __aiter__(self) -> AsyncIterator[dict[str, Any]]:
        return self._iter_events()

    async def _iter_events(self) -> AsyncIterator[dict[str, Any]]:
        while True:
            ev = await self._events.forever()
            yield ev
            if ev.get("event") == "shutdown":
                return

    async def next(self, timeout_ms: int = 30000) -> dict[str, Any]:
        return await self._events.next(timeout_ms)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncApproval:
    """Async wrapper over :class:`leynet.Approval`."""

    def __init__(self, inner: Approval) -> None:
        self._inner = inner

    @property
    def card(self) -> str:
        return self._inner.card

    @property
    def access(self) -> int:
        return self._inner.access

    async def __aenter__(self) -> AsyncApproval:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def confirm(self, *, threshold: int = 0, previous: str | None = None) -> str:
        return await _run(self._inner.confirm, threshold=threshold, previous=previous)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncGroup:
    """Async wrapper over :class:`leynet.Group`."""

    def __init__(self, inner: Group) -> None:
        self._inner = inner

    async def __aenter__(self) -> AsyncGroup:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def send(self, data: bytes | bytearray | memoryview) -> dict[str, Any]:
        return await _run(self._inner.send, data)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncTopic:
    """Async wrapper over :class:`leynet.Topic`."""

    def __init__(self, inner: Topic) -> None:
        self._inner = inner

    async def __aenter__(self) -> AsyncTopic:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def lag(self) -> dict[str, Any]:
        return await _run(self._inner.lag)

    async def evict(self, reader: str) -> None:
        await _run(self._inner.evict, reader)

    async def advance(self, peer_ids: Sequence[str], *, depth: int = 0) -> int:
        return await _run(self._inner.advance, peer_ids, depth=depth)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncSubscriber:
    """Async wrapper over :class:`leynet.Subscriber`."""

    def __init__(self, inner: Subscriber) -> None:
        self._inner = inner

    async def __aenter__(self) -> AsyncSubscriber:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def publish(self, writer: str, data: bytes | bytearray | memoryview) -> int:
        return await _run(self._inner.publish, writer, data)

    async def next(self) -> TopicEntry | None:
        return await _run(self._inner.next)

    async def acknowledge(self, position: int) -> None:
        await _run(self._inner.acknowledge, position)

    async def reconcile(self, key: str, original_epoch: int) -> int:
        return await _run(self._inner.reconcile, key, original_epoch)

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncRecoveryWatch:
    """Async wrapper over :class:`leynet.RecoveryWatch`."""

    def __init__(self, inner: RecoveryWatch) -> None:
        self._inner = inner

    async def __aenter__(self) -> AsyncRecoveryWatch:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def wait(self, timeout_ms: int = 30000) -> bool:
        try:
            return await _run(self._inner.wait, timeout_ms)
        except asyncio.CancelledError:
            self._inner.cancel()
            raise

    def cancel(self) -> None:
        self._inner.cancel()

    async def aclose(self) -> None:
        await _run(self._inner.close)


class AsyncPeer:
    """Async peer reference bound to an :class:`AsyncNetwork`."""

    def __init__(self, network: AsyncNetwork, inner: Peer) -> None:
        self.network = network
        self._inner = inner

    @property
    def id(self) -> str:
        return self._inner.id

    async def channel(
        self,
        name: str,
        *,
        delivery: Delivery = Delivery.ORDERED,
        priority: Priority = Priority.NORMAL,
        ttl_ms: int = 0,
        passive: bool = False,
        timeout_ms: int = 30000,
    ) -> AsyncChannel:
        ch = await _run(
            self._inner.channel,
            name,
            delivery=delivery,
            priority=priority,
            ttl_ms=ttl_ms,
            passive=passive,
            timeout_ms=timeout_ms,
        )
        return AsyncChannel(ch)

    async def stream(self, name: str, stream: int, *, timeout_ms: int = 30000) -> AsyncChannel:
        ch = await _run(self._inner.stream, name, stream, timeout_ms=timeout_ms)
        return AsyncChannel(ch)

    async def service(
        self,
        name: str,
        *,
        passive: bool = False,
        timeout_ms: int = 30000,
    ) -> AsyncChannel:
        ch = await _run(
            self._inner.service,
            name,
            passive=passive,
            timeout_ms=timeout_ms,
        )
        return AsyncChannel(ch)

    async def rpc(
        self,
        name: str,
        *,
        listen: bool = False,
        timeout_ms: int = 30000,
    ) -> AsyncService:
        svc = await _run(
            self._inner.rpc,
            name,
            listen=listen,
            timeout_ms=timeout_ms,
        )
        return AsyncService(svc)

    async def send_file(
        self,
        name: str,
        path: str | os.PathLike[str],
        *,
        key: str | None = None,
        attempts: int = 0,
        reconcile: bool = False,
        control: TransferControl | None = None,
    ) -> TransferReceipt:
        return await _run(
            self._inner.send_file,
            name,
            path,
            key=key,
            attempts=attempts,
            reconcile=reconcile,
            control=control,
        )

    async def receive_file(
        self,
        name: str,
        path: str | os.PathLike[str],
        limit: int,
        *,
        key: str | None = None,
        attempts: int = 0,
        reconcile: bool = False,
        control: TransferControl | None = None,
    ) -> TransferReceipt:
        return await _run(
            self._inner.receive_file,
            name,
            path,
            limit,
            key=key,
            attempts=attempts,
            reconcile=reconcile,
            control=control,
        )


class AsyncNetwork:
    """First-class Python `asyncio` wrapper over :class:`leynet.Network`.

    Every call that waits has a thread of its own, so none holds up another, and
    both ends of a pair, listeners, RPC servers, and file transfers compose
    effortlessly with :func:`asyncio.gather` and ``async with``.
    """

    def __init__(self, inner: Network) -> None:
        self._inner = inner
        self._unclaimed: collections.deque[str] = collections.deque()

    @classmethod
    async def open(
        cls,
        secret32: bytes | bytearray | memoryview | None,
        namespace: str,
        *,
        key_store: KeyStore | None = None,
        extensions: Extensions | None = None,
        network_io: NetworkIo | None = None,
        directory: str | os.PathLike[str] | None = None,
        meeting: str | None = None,
        config: str | dict[str, Any] | None = None,
        profile: DeploymentProfile = DeploymentProfile.DESKTOP,
        wrapped: bool = False,
        require_protection: KeyProtection = KeyProtection.SOFTWARE,
    ) -> AsyncNetwork:
        net = await _run(
            Network,
            secret32,
            namespace,
            key_store=key_store,
            extensions=extensions,
            network_io=network_io,
            directory=directory,
            meeting=meeting,
            config=config,
            profile=profile,
            wrapped=wrapped,
            require_protection=require_protection,
        )
        return cls(net)

    @property
    def sync(self) -> Network:
        return self._inner

    async def __aenter__(self) -> AsyncNetwork:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    def peer(self, peer_id: str) -> AsyncPeer:
        return AsyncPeer(self, self._inner.peer(peer_id))

    async def owner(self) -> AsyncPeer | None:
        owner = await _run(self._inner.owner)
        return AsyncPeer(self, owner) if owner is not None else None

    async def contact_card(self) -> str:
        return await _run(self._inner.contact_card)

    async def snapshot(self) -> dict[str, Any]:
        return await _run(self._inner.snapshot)

    async def health(self) -> dict[str, Any]:
        return await _run(self._inner.health)

    async def diagnostics(self) -> dict[str, Any]:
        return await _run(self._inner.diagnostics)

    async def pressure(self) -> dict[str, Any]:
        return await _run(self._inner.pressure)

    async def invite(self, access: Access = Access.SERVICES) -> str:
        return await _run(self._inner.invite, access)

    async def cancel_invite(self) -> None:
        await _run(self._inner.cancel_invite)

    async def _invited(self, call: Callable[[], Any], unclaimed: Callable[[Any], Any]) -> Any:
        """Wait for the invited device, or withdraw the invitation.

        The thread that waits cannot be stopped otherwise. It would let in the
        next device, and nobody would hear of it.
        """
        joining = _start(call)
        try:
            await asyncio.wait({joining})
        except asyncio.CancelledError:
            await _settle(joining, _start(self._inner.cancel_invite))
            if joining.exception() is None:
                await _settle(_start(unclaimed, joining.result()))
            raise
        return joining.result()

    async def accept(self) -> AsyncPeer:
        """Wait until the invited device has joined.

        Cancelling this, for example with :func:`asyncio.wait_for`, withdraws the
        invitation. A device that joins in that very moment is for the next call.
        """
        if self._unclaimed:
            return self.peer(self._unclaimed.popleft())
        return self.peer(await self._invited(self._inner.accept, self._unclaimed.append))

    async def review(self) -> AsyncApproval:
        """Wait until the invited device asks to join, and decide about it.

        Cancelling this withdraws the invitation, as with :meth:`accept`.
        """
        return AsyncApproval(await self._invited(self._inner.review, Approval.close))

    async def pair(self, code: str) -> AsyncPeer:
        return self.peer(await _run(self._inner.pair, code))

    async def set_member(self, peer_id: str, name: str, access: Access) -> None:
        await _run(self._inner.set_member, peer_id, name, access)

    async def revoke(self, peer_id: str) -> None:
        await _run(self._inner.revoke, peer_id)

    async def forget(self, peer_id: str) -> None:
        await _run(self._inner.forget, peer_id)

    async def listen(self, name: str, allow: Sequence[str] | None = None) -> AsyncListener:
        return AsyncListener(await _run(self._inner.listen, name, allow=allow))

    async def serve(self, name: str, allow: Sequence[str] | None = None) -> AsyncService:
        return AsyncService(await _run(self._inner.serve, name, allow=allow))

    def events(self) -> AsyncEvents:
        return AsyncEvents(self._inner.events())

    async def group(self, name: str, peer_ids: Sequence[str]) -> AsyncGroup:
        return AsyncGroup(await _run(self._inner.group, name, peer_ids))

    async def start_topic(
        self,
        name: str,
        peer_ids: Sequence[str],
        *,
        epoch: int,
        directory: str | os.PathLike[str],
    ) -> AsyncTopic:
        return AsyncTopic(
            await _run(self._inner.start_topic, name, peer_ids, epoch=epoch, directory=directory)
        )

    async def subscribe(self, owner: str, name: str, *, epoch: int) -> AsyncSubscriber:
        return AsyncSubscriber(await _run(self._inner.subscribe, owner, name, epoch=epoch))

    def recovery_watch(self) -> AsyncRecoveryWatch:
        return AsyncRecoveryWatch(self._inner.recovery_watch())

    def open_transport(self, count: int) -> Transport:
        return self._inner.open_transport(count)

    async def lifecycle(self, operation: Lifecycle) -> None:
        await _run(self._inner.lifecycle, operation)

    async def migrate(self, network_io: NetworkIo) -> None:
        await _run(self._inner.migrate, network_io)

    async def shutdown(self) -> None:
        await _run(self._inner.shutdown)

    async def aclose(self) -> None:
        await _run(self._inner.close)
