"""LeyNet channels, listeners, streaming RPC services, calls, events, and transfer receipts."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from enum import IntEnum
import json
import os
from typing import Any, Callable, Iterator

from ._native import (
    NativeHandle,
    bytes_arg,
    check_status,
    encode_cstr,
    get_lib,
    take_c_bytes,
    take_c_string,
    validate_u32,
    validate_u64,
)
from .errors import Status


class Delivery(IntEnum):
    """Message delivery modes matching `leynet.h`."""

    ORDERED = 0
    DATAGRAM = 1
    SEQUENCED = 2
    LATEST = 3


class Priority(IntEnum):
    """Channel scheduling priority matching `leynet.h`."""

    NORMAL = 0
    BACKGROUND = 1
    INTERACTIVE = 2


@dataclass(frozen=True)
class TransferReceipt:
    """Verified completion receipt for a LeyNet file transfer."""

    bytes: int
    resumed_from: int
    sha256: bytes

    @property
    def sha256_hex(self) -> str:
        """Lowercase hex representation of the verified SHA-256 digest."""
        return self.sha256.hex()


class Channel:
    """Bidirectional authenticated LeyNet message channel (`LeyNetMessages`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(
            raw_ptr,
            self._lib.leynet_messages_free,
            cancel_fn=self._lib.leynet_messages_cancel,
        )

    def __enter__(self) -> Channel:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    @property
    def peer_id(self) -> str:
        """Remote peer ID bound to this channel."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_messages_peer(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def send(
        self,
        data: bytes | bytearray | memoryview,
        *,
        stream: int = 1,
        timeout_ms: int = 0,
    ) -> None:
        """Send a message and wait until acknowledged (or transmitted if unordered)."""
        stream_u32 = validate_u32(stream, "stream")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_messages_send(ptr, stream_u32, buf_ptr, length, timeout_u32)
            check_status(self._lib, status)

    def queue(
        self,
        data: bytes | bytearray | memoryview,
        *,
        stream: int = 1,
    ) -> None:
        """Enqueue a message without waiting a round trip. Call :meth:`flush` to confirm."""
        stream_u32 = validate_u32(stream, "stream")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_messages_queue(ptr, stream_u32, buf_ptr, length)
            check_status(self._lib, status)

    def flush(self, timeout_ms: int = 0) -> None:
        """Wait until every previously queued message has been acknowledged by the peer."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_messages_flush(ptr, timeout_u32)
            check_status(self._lib, status)

    def receive(self, timeout_ms: int = 30000) -> tuple[int, bytes]:
        """Receive the next `(stream_id, payload)` tuple. `timeout_ms=0` polls."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            stream = ctypes.c_uint32(0)
            out_data = ctypes.c_void_p()
            out_len = ctypes.c_size_t(0)
            status = self._lib.leynet_messages_receive(
                ptr,
                timeout_u32,
                ctypes.byref(stream),
                ctypes.byref(out_data),
                ctypes.byref(out_len),
            )
            check_status(self._lib, status)
            payload = take_c_bytes(self._lib, out_data.value, out_len.value)
            return int(stream.value), payload

    def stats(self) -> dict[str, Any]:
        """Return live channel flow-control and delivery statistics."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_messages_stats(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def close(self) -> None:
        """Idempotently close and release this channel handle.

        Calls that still wait on it in other threads end with ``Status.CANCELLED``.
        Messages from :meth:`queue` can get lost, so call :meth:`flush` first.
        """
        self._handle.close()


class Listener:
    """Reusable listener accepting incoming channels (`LeyNetListener`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_listener_free)

    def __enter__(self) -> Listener:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def accept(self, *, wait: bool = True, timeout_ms: int = 30000) -> Channel:
        """Accept the next incoming channel from an allowed peer."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_listener_accept(
                ptr,
                bool(wait),
                timeout_u32,
                ctypes.byref(out),
            )
            check_status(self._lib, status)
            return Channel(int(out.value), self._parent)

    def close(self) -> None:
        """Idempotently close and release this listener handle."""
        self._handle.close()


class Call:
    """Single streaming RPC invocation (`LeyNetCall`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(
            raw_ptr,
            self._lib.leynet_call_free,
            cancel_fn=self._lib.leynet_call_cancel,
        )

    def __enter__(self) -> Call:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def __iter__(self) -> Iterator[bytes]:
        while True:
            chunk = self.next()
            if chunk is None:
                return
            yield chunk

    def caller(self) -> str:
        """Return the caller's peer ID (valid on an incoming call before answering)."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_call_peer(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def next(self) -> bytes | None:
        """Read the request body (server) or next reply chunk (client).

        Returns ``None`` when the stream has ended (``Status.EMPTY``), and
        ``b""`` for a zero-length chunk with ``Status.OK``.
        """
        with self._handle.borrow() as ptr:
            out_data = ctypes.c_void_p()
            out_len = ctypes.c_size_t(0)
            status = self._lib.leynet_call_next(ptr, ctypes.byref(out_data), ctypes.byref(out_len))
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            return take_c_bytes(self._lib, out_data.value, out_len.value)

    def _reply_raw(self, data: bytes | bytearray | memoryview, finish: bool) -> None:
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_call_reply(ptr, buf_ptr, length, bool(finish))
            check_status(self._lib, status)

    def reply(self, data: bytes | bytearray | memoryview = b"", *, finish: bool = False) -> None:
        """Send a streaming reply chunk on an incoming call.

        If ``finish=True`` and ``data`` is non-empty, sends ``data`` as a chunk
        and then finishes the stream cleanly.
        """
        if finish:
            buf_ptr, length, _keep = bytes_arg(data)
            if length > 0:
                with self._handle.borrow() as ptr:
                    status = self._lib.leynet_call_reply(ptr, buf_ptr, length, False)
                    check_status(self._lib, status)
            self.finish()
            return
        self._reply_raw(data, False)

    def finish(self) -> None:
        """Complete an incoming streaming RPC reply."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_call_reply(ptr, ctypes.c_void_p(0), 0, True)
            check_status(self._lib, status)

    def cancel(self) -> None:
        """Cancel an in-flight call (safe concurrently with :meth:`next` or :meth:`reply`)."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_call_cancel(ptr)
            check_status(self._lib, status)

    def begin(self, directory: str | os.PathLike[str]) -> tuple[bytes, bytes] | None:
        """Begin a durable reducer call against `directory`.

        Returns ``(stored_state, command)``, or ``None`` if this command was
        already applied and answered (`Status.EMPTY`).
        """
        dir_b = encode_cstr(os.fspath(directory), "directory")
        with self._handle.borrow() as ptr:
            state_ptr = ctypes.c_void_p()
            state_len = ctypes.c_size_t(0)
            cmd_ptr = ctypes.c_void_p()
            cmd_len = ctypes.c_size_t(0)
            status = self._lib.leynet_call_begin(
                ptr,
                dir_b,
                ctypes.byref(state_ptr),
                ctypes.byref(state_len),
                ctypes.byref(cmd_ptr),
                ctypes.byref(cmd_len),
            )
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            state_bytes = take_c_bytes(self._lib, state_ptr.value, state_len.value)
            cmd_bytes = take_c_bytes(self._lib, cmd_ptr.value, cmd_len.value)
            return state_bytes, cmd_bytes

    def commit(self, state: bytes | bytearray | memoryview) -> None:
        """Persist `state` atomically and answer a durable reducer call started with :meth:`begin`."""
        buf_ptr, length, _keep = bytes_arg(state)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_call_commit(ptr, buf_ptr, length)
            check_status(self._lib, status)

    def apply(
        self,
        directory: str | os.PathLike[str],
        reducer: Callable[[bytes, bytes], bytes | bytearray | memoryview],
    ) -> bool:
        """Answer a durable command with :meth:`begin` and :meth:`commit`.

        `reducer` gets the stored state and the command, and returns the next
        state. Returns ``False`` if this command was applied before.
        """
        step = self.begin(directory)
        if step is None:
            return False
        self.commit(reducer(*step))
        return True

    def close(self) -> None:
        """Idempotently close and release this call handle."""
        self._handle.close()


class Service:
    """Streaming RPC service client or listener (`LeyNetService`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_service_free)

    def __enter__(self) -> Service:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def call(
        self,
        data: bytes | bytearray | memoryview,
        *,
        timeout_ms: int = 30000,
    ) -> Call:
        """Invoke a streaming RPC request on a service client."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_service_call(
                ptr,
                buf_ptr,
                length,
                timeout_u32,
                ctypes.byref(out),
            )
            check_status(self._lib, status)
            return Call(int(out.value), self)

    def accept(self, timeout_ms: int = 30000) -> Call:
        """Accept the next incoming RPC call on a service server/listener."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_service_accept(ptr, timeout_u32, ctypes.byref(out))
            check_status(self._lib, status)
            return Call(int(out.value), self)

    def submit(
        self,
        writer: str,
        data: bytes | bytearray | memoryview,
        *,
        timeout_ms: int = 30000,
    ) -> dict[str, Any]:
        """Submit a sequential durable command under `writer` and return the verified receipt JSON."""
        writer_b = encode_cstr(writer, "writer")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_service_submit(
                ptr, writer_b, buf_ptr, length, timeout_u32, ctypes.byref(out)
            )
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def commit(
        self,
        sequence: int,
        data: bytes | bytearray | memoryview,
        *,
        timeout_ms: int = 30000,
    ) -> dict[str, Any]:
        """Submit an explicit-sequence durable command and return the verified receipt JSON."""
        seq_u64 = validate_u64(sequence, "sequence")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_service_commit(
                ptr, seq_u64, buf_ptr, length, timeout_u32, ctypes.byref(out)
            )
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def close(self) -> None:
        """Idempotently close and release this service handle."""
        self._handle.close()


class Events:
    """Independent cursor over network lifecycle and membership events (`LeyNetEvents`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_events_free)

    def __enter__(self) -> Events:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def next(self, timeout_ms: int = 1000) -> dict[str, Any]:
        """Wait for and return the next network event dict. `timeout_ms=0` polls."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_events_next(ptr, timeout_u32, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def close(self) -> None:
        """Idempotently close and release this event cursor."""
        self._handle.close()
