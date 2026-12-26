"""Advanced LeyNet handles: groups, durable topics, enrollment review, recovery, and carriers."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from enum import IntEnum
import json
from typing import Any, Sequence

from ._native import (
    NativeHandle,
    bytes_arg,
    check_status,
    encode_cstr,
    encode_optional_cstr,
    get_lib,
    take_c_bytes,
    take_c_string,
    validate_u8,
    validate_u16,
    validate_u32,
    validate_u64,
)
from .errors import LeyNetError, Status


def encode_peer_ids(peer_ids: Sequence[str], field_name: str = "peer_ids") -> bytes:
    """Validate and comma-join a non-empty peer ID list for FFI calls."""
    ids = list(peer_ids)
    if not ids:
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must not be empty.",
        )
    for peer_id in ids:
        encode_cstr(peer_id, field_name)
        if "," in peer_id:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Peer IDs must not contain commas.",
            )
    return ",".join(ids).encode("utf-8")


class TransferCommand(IntEnum):
    """Transfer control operations matching `leynet.h`."""

    PAUSE = 0
    RESUME = 1
    CANCEL = 2


@dataclass(frozen=True)
class TopicEntry:
    """One durable ordered message read from a :class:`Subscriber`."""

    position: int
    author: str
    sequence: int
    data: bytes


class Group:
    """Fixed-membership multicast group (`LeyNetGroup`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(
            raw_ptr,
            self._lib.leynet_group_free,
            cancel_fn=self._lib.leynet_group_cancel,
        )

    def __enter__(self) -> Group:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def send(self, data: bytes | bytearray | memoryview) -> dict[str, Any]:
        """Deliver `data` to all group members and return the per-recipient receipt JSON."""
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_group_send(ptr, buf_ptr, length, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def close(self) -> None:
        """Idempotently close and release this group handle.

        A :meth:`send` or :meth:`Network.deliver_recovery` that still waits in another
        thread ends with ``Status.CANCELLED`` and without a receipt. Some members can
        have the message by then, so check with each before you send it again.
        """
        self._handle.close()


class Topic:
    """Owner-hosted durable ordered topic (`LeyNetTopic`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_topic_free)

    def __enter__(self) -> Topic:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def lag(self) -> dict[str, Any]:
        """Return `{epoch, position, lag}` for this topic."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_topic_lag(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def evict(self, reader: str) -> None:
        """Evict a lagging reader peer from this topic."""
        reader_b = encode_cstr(reader, "reader")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_topic_evict(ptr, reader_b)
            check_status(self._lib, status)

    def advance(self, peer_ids: Sequence[str], *, depth: int = 0) -> int:
        """Advance topic membership to `peer_ids` and return the new epoch."""
        peers_b = encode_peer_ids(peer_ids, "peer_ids")
        depth_u32 = validate_u32(depth, "depth")
        with self._handle.borrow() as ptr:
            out_epoch = ctypes.c_uint64(0)
            status = self._lib.leynet_topic_advance(
                ptr, peers_b, depth_u32, ctypes.byref(out_epoch)
            )
            check_status(self._lib, status)
            return int(out_epoch.value)

    def close(self) -> None:
        """Idempotently close and release this topic handle."""
        self._handle.close()


class Subscriber:
    """Subscriber cursor for a durable ordered topic (`LeyNetSubscriber`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_subscriber_free)

    def __enter__(self) -> Subscriber:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def publish(self, writer: str, data: bytes | bytearray | memoryview) -> int:
        """Publish `data` under durable writer identity `writer` and return its log position."""
        writer_b = encode_cstr(writer, "writer")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            out_pos = ctypes.c_uint64(0)
            status = self._lib.leynet_subscriber_publish(
                ptr, writer_b, buf_ptr, length, ctypes.byref(out_pos)
            )
            check_status(self._lib, status)
            return int(out_pos.value)

    def next(self) -> TopicEntry | None:
        """Read the next entry, or ``None`` if currently at the tail (`Status.EMPTY`)."""
        with self._handle.borrow() as ptr:
            pos = ctypes.c_uint64(0)
            author = ctypes.c_void_p()
            seq = ctypes.c_uint64(0)
            out_data = ctypes.c_void_p()
            out_len = ctypes.c_size_t(0)
            status = self._lib.leynet_subscriber_next(
                ptr,
                ctypes.byref(pos),
                ctypes.byref(author),
                ctypes.byref(seq),
                ctypes.byref(out_data),
                ctypes.byref(out_len),
            )
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            author_str = take_c_string(self._lib, author.value)
            payload = take_c_bytes(self._lib, out_data.value, out_len.value)
            return TopicEntry(
                position=int(pos.value),
                author=author_str,
                sequence=int(seq.value),
                data=payload,
            )

    def acknowledge(self, position: int) -> None:
        """Acknowledge consumption up through `position`."""
        pos_u64 = validate_u64(position, "position")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_subscriber_acknowledge(ptr, pos_u64)
            check_status(self._lib, status)

    def reconcile(self, key: str, original_epoch: int) -> int:
        """Reconcile an uncertain publish from `original_epoch`. Returns position (0 = not committed)."""
        key_b = encode_cstr(key, "key")
        epoch_u64 = validate_u64(original_epoch, "original_epoch")
        with self._handle.borrow() as ptr:
            out_pos = ctypes.c_uint64(0)
            status = self._lib.leynet_subscriber_reconcile(
                ptr, key_b, epoch_u64, ctypes.byref(out_pos)
            )
            check_status(self._lib, status)
            return int(out_pos.value)

    def close(self) -> None:
        """Idempotently close and release this subscriber handle."""
        self._handle.close()


class Approval:
    """Pending pairing enrollment awaiting explicit owner review (`LeyNetApproval`)."""

    def __init__(self, raw_ptr: int, card: str, access: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self.card = card
        self.access = access
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_approval_free)

    def __enter__(self) -> Approval:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def confirm(self, *, threshold: int = 0, previous: str | None = None) -> str:
        """Confirm this pending enrollment and return the enrolled peer ID."""
        thresh_u8 = validate_u8(threshold, "threshold")
        prev_b = encode_optional_cstr(previous, "previous")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_approval_confirm(ptr, thresh_u8, prev_b, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def close(self) -> None:
        """Decline (if unconfirmed) and release this approval handle."""
        self._handle.close()


class RecoveryWatch:
    """Blocking watch for recovery readiness notifications (`LeyNetRecoveryWatch`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(
            raw_ptr,
            self._lib.leynet_recovery_watch_free,
            cancel_fn=self._lib.leynet_recovery_cancel,
        )

    def __enter__(self) -> RecoveryWatch:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def wait(self, timeout_ms: int = 1000) -> bool:
        """Wait for a recovery hint or timeout. Returns ``False`` on clean shutdown (`Status.EMPTY`)."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_recovery_wait(ptr, timeout_u32)
            if status == int(Status.EMPTY):
                return False
            check_status(self._lib, status)
            return True

    def cancel(self) -> None:
        """Permanently cancel any current or future :meth:`wait` call."""
        with self._handle.borrow() as ptr:
            self._lib.leynet_recovery_cancel(ptr)

    def close(self) -> None:
        """Idempotently close and release this watch handle."""
        self._handle.close()


class TransferControl:
    """Thread-safe pause/resume/cancel/progress controller for one file transfer (`LeyNetTransfer`)."""

    def __init__(self) -> None:
        self._lib = get_lib()
        raw = self._lib.leynet_transfer_create()
        self._handle = NativeHandle(int(raw), self._lib.leynet_transfer_free)

    def __enter__(self) -> TransferControl:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def command(self, op: TransferCommand | int) -> None:
        """Send a :class:`TransferCommand` (`PAUSE`, `RESUME`, or `CANCEL`)."""
        op_u8 = validate_u8(int(op), "op")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_transfer_command(ptr, op_u8)
            check_status(self._lib, status)

    def pause(self) -> None:
        """Pause the associated transfer."""
        self.command(TransferCommand.PAUSE)

    def resume(self) -> None:
        """Resume a paused transfer."""
        self.command(TransferCommand.RESUME)

    def cancel(self) -> None:
        """Cancel the associated transfer."""
        self.command(TransferCommand.CANCEL)

    def progress(self) -> dict[str, Any]:
        """Return `{bytes, total, resumed_from, published}` progress snapshot."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_transfer_progress(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def close(self) -> None:
        """Idempotently release this transfer control handle."""
        self._handle.close()


class Transport:
    """Custom pluggable datagram carrier attached to a network (`LeyNetTransport`)."""

    def __init__(self, raw_ptr: int, parent: object) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_transport_free)

    def __enter__(self) -> Transport:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def set_path(
        self,
        index: int,
        *,
        mtu: int,
        rtt_ms: int,
        loss_per_mille: int = 0,
        metered: bool = False,
    ) -> None:
        """Update path telemetry (`mtu`, `rtt_ms`, `loss_per_mille`, `metered`) for path `index`."""
        idx_u8 = validate_u8(index, "index")
        mtu_u16 = validate_u16(mtu, "mtu")
        rtt_u32 = validate_u32(rtt_ms, "rtt_ms")
        loss_u16 = validate_u16(loss_per_mille, "loss_per_mille")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_transport_path(
                ptr, idx_u8, mtu_u16, rtt_u32, loss_u16, bool(metered)
            )
            check_status(self._lib, status)

    def ingest(self, index: int, data: bytes | bytearray | memoryview) -> None:
        """Feed an inbound carrier datagram received on path `index` into LeyNet."""
        idx_u8 = validate_u8(index, "index")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_transport_ingest(ptr, idx_u8, buf_ptr, length)
            check_status(self._lib, status)

    def egress(self, index: int) -> tuple[str, bytes] | None:
        """Read the next outbound `(peer_id, datagram)` for path `index`, or ``None`` if empty."""
        idx_u8 = validate_u8(index, "index")
        with self._handle.borrow() as ptr:
            peer_out = ctypes.c_void_p()
            data_out = ctypes.c_void_p()
            len_out = ctypes.c_size_t(0)
            status = self._lib.leynet_transport_egress(
                ptr,
                idx_u8,
                ctypes.byref(peer_out),
                ctypes.byref(data_out),
                ctypes.byref(len_out),
            )
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            peer_id = take_c_string(self._lib, peer_out.value)
            payload = take_c_bytes(self._lib, data_out.value, len_out.value)
            return peer_id, payload

    def close(self) -> None:
        """Idempotently close and release this carrier transport handle."""
        self._handle.close()
