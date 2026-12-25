"""Lower-level packet-owning LeyNet host (`LeyNetHost`) and raw `LNC1` channel (`LeyNetChannel`)."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import json
from typing import Any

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
    validate_u32,
)
from .errors import LeyNetError, Status


@dataclass(frozen=True)
class RawChannelEvent:
    """One inbound raw `LNC1` frame or path-revision reset received on a :class:`RawChannel`."""

    is_reset: bool
    path_revision: int
    data: bytes


class RawChannel:
    """Raw scoped `LNC1` frame handle opened on a :class:`Host` (`LeyNetChannel`)."""

    def __init__(self, raw_ptr: int, parent: Host) -> None:
        self._lib = get_lib()
        self._parent = parent
        self._handle = NativeHandle(raw_ptr, self._lib.leynet_channel_free)

    def __enter__(self) -> RawChannel:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    @property
    def path_revision(self) -> int:
        """Current monotonic transport `path_revision` bound to this channel."""
        with self._handle.borrow() as ptr:
            return int(self._lib.leynet_channel_path_revision(ptr))

    def send(self, frame: bytes | bytearray | memoryview) -> None:
        """Send one raw `LNC1` frame over the bound peer and scope."""
        buf_ptr, length, _keep = bytes_arg(frame)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_channel_send(ptr, buf_ptr, length)
            check_status(self._lib, status)

    def recv(self, timeout_ms: int = 30000) -> RawChannelEvent:
        """Receive the next raw `LNC1` frame or path-revision reset event."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            is_reset = ctypes.c_bool(False)
            path_rev = ctypes.c_uint64(0)
            out_data = ctypes.c_void_p()
            out_len = ctypes.c_size_t(0)
            status = self._lib.leynet_channel_recv(
                ptr,
                timeout_u32,
                ctypes.byref(is_reset),
                ctypes.byref(path_rev),
                ctypes.byref(out_data),
                ctypes.byref(out_len),
            )
            check_status(self._lib, status)
            payload = take_c_bytes(self._lib, out_data.value, out_len.value)
            return RawChannelEvent(
                is_reset=bool(is_reset.value),
                path_revision=int(path_rev.value),
                data=payload,
            )

    def close(self) -> None:
        """Idempotently close and release this raw channel handle."""
        self._handle.close()


class Host:
    """Lower-level packet-owning LeyNet host handle (`LeyNetHost`)."""

    def __init__(
        self,
        secret32: bytes | bytearray | memoryview,
        *,
        config: str | dict[str, Any] | None = None,
        profiles: str | None = None,
    ) -> None:
        self._lib = get_lib()
        if not isinstance(secret32, (bytes, bytearray, memoryview)):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "secret32 must be a 32-byte bytes-like object.",
            )
        mv = memoryview(secret32)
        if mv.ndim != 1 or mv.itemsize != 1:
            mv = mv.cast("B")
        if len(mv) != 32:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "secret32 must be exactly 32 bytes.",
            )
        secret_buf = (ctypes.c_uint8 * 32).from_buffer_copy(mv)
        if isinstance(config, dict):
            cfg_b: bytes | None = encode_cstr(json.dumps(config), "config")
        else:
            cfg_b = encode_optional_cstr(config, "config")
        prof_b = encode_optional_cstr(profiles, "profiles")

        out = ctypes.c_void_p()
        try:
            status = self._lib.leynet_host_create(
                ctypes.c_void_p(ctypes.addressof(secret_buf)),
                cfg_b,
                prof_b,
                ctypes.byref(out),
            )
            check_status(self._lib, status)
        finally:
            ctypes.memset(ctypes.addressof(secret_buf), 0, 32)
        self._handle = NativeHandle(int(out.value), self._lib.leynet_host_free)

    def __enter__(self) -> Host:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    def profiles_json(self) -> str:
        """Export the opaque persisted profiles JSON for this host."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_host_profiles_json(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def snapshot_json(self) -> str:
        """Return the raw JSON peer/mesh snapshot for this host."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_host_snapshot_json(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def snapshot(self) -> dict[str, Any]:
        """Return the parsed peer/mesh snapshot for this host."""
        return json.loads(self.snapshot_json())

    def start(self, options: str | dict[str, Any] | None = None) -> None:
        """Start the host UDP/relay transport worker."""
        if isinstance(options, dict):
            opts_b: bytes | None = encode_cstr(json.dumps(options), "options")
        else:
            opts_b = encode_optional_cstr(options, "options")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_host_start(ptr, opts_b)
            check_status(self._lib, status)

    def stop(self) -> None:
        """Stop the host transport worker without freeing the handle."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_host_stop(ptr)
            check_status(self._lib, status)

    def trust_contact(self, contact: str | dict[str, Any]) -> str:
        """Add or update a pinned contact and return updated profiles JSON."""
        contact_b = encode_cstr(
            json.dumps(contact) if isinstance(contact, dict) else contact,
            "contact",
        )
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_host_trust_contact(ptr, contact_b, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def forget_peer(self, peer_id: str) -> str:
        """Remove a peer by 16-char hex ID and return updated profiles JSON."""
        peer_b = encode_cstr(peer_id, "peer_id")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_host_forget_peer(ptr, peer_b, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def set_nearby(self, peer_id: str, endpoint: str | None) -> None:
        """Set or clear a transient LAN endpoint hint for an addressless contact."""
        peer_b = encode_cstr(peer_id, "peer_id")
        ep_b = encode_optional_cstr(endpoint, "endpoint")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_host_nearby(ptr, peer_b, ep_b)
            check_status(self._lib, status)

    def inject(self, layer: int, data: bytes | bytearray | memoryview) -> None:
        """Inject a raw IP (`layer=0`) or Ethernet (`layer=1`) frame into the mesh."""
        layer_u8 = validate_u8(layer, "layer")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_host_inject(ptr, layer_u8, buf_ptr, length)
            check_status(self._lib, status)

    def read_packet(self) -> tuple[int, bytes] | None:
        """Read the next decrypted `(layer, payload)` packet, or `None` if empty."""
        with self._handle.borrow() as ptr:
            layer = ctypes.c_uint8(0)
            out_data = ctypes.c_void_p()
            out_len = ctypes.c_size_t(0)
            status = self._lib.leynet_host_read_packet(
                ptr,
                ctypes.byref(layer),
                ctypes.byref(out_data),
                ctypes.byref(out_len),
            )
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            return int(layer.value), take_c_bytes(self._lib, out_data.value, out_len.value)

    def grant_scope(self, peer_id: str, scope: int) -> None:
        """Grant explicit `AppScope` (`1..=255`) for `peer_id`."""
        peer_b = encode_cstr(peer_id, "peer_id")
        scope_u8 = validate_u8(scope, "scope")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_host_grant_scope(ptr, peer_b, scope_u8)
            check_status(self._lib, status)

    def revoke_scope(self, peer_id: str, scope: int) -> None:
        """Revoke `AppScope` (`1..=255`) for `peer_id`."""
        peer_b = encode_cstr(peer_id, "peer_id")
        scope_u8 = validate_u8(scope, "scope")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_host_revoke_scope(ptr, peer_b, scope_u8)
            check_status(self._lib, status)

    def open_channel(self, peer_id: str, scope: int) -> RawChannel:
        """Open a raw scoped `LNC1` channel handle for `(peer_id, scope)`."""
        peer_b = encode_cstr(peer_id, "peer_id")
        scope_u8 = validate_u8(scope, "scope")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_host_open_channel(ptr, peer_b, scope_u8, ctypes.byref(out))
            check_status(self._lib, status)
            return RawChannel(int(out.value), self)

    def close(self) -> None:
        """Idempotently close and release this host handle."""
        self._handle.close()
