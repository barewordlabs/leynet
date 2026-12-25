"""Thread-safe Python callback adapters for `LeyNetKeyStore` and `LeyNetExtensions`."""

from __future__ import annotations

import ctypes
from enum import IntEnum
import threading
from typing import Callable, Sequence

from ._native import (
    EXT_ALLOW_CB,
    EXT_READ_CB,
    EXT_WRITE_CB,
    KEYSTORE_AGREE_CB,
    KEYSTORE_PUBLIC_CB,
    LIFETIME_CB,
    NETIO_BIND_UDP_CB,
    NETIO_CONNECT_TCP_CB,
    NETIO_LOCAL_IP_CB,
    NETIO_RESOLVE_CB,
    NETIO_VALID_CB,
    LeyNetExtensions,
    LeyNetKeyStore,
    LeyNetNetworkIo,
    check_status,
    get_lib,
)
from .errors import LeyNetError, Status


class ChannelKind(IntEnum):
    """Channel kind values passed to :class:`Extensions` ``allow`` callbacks."""

    MESSAGES = 0
    SERVICE = 1
    STREAM = 2
    FILE = 3
    DATAGRAM = 4
    SEQUENCED = 5
    LATEST = 6
    RPC = 7


# ---------------------------------------------------------------------------
# Thread-safe global callback registry keyed by opaque integer context token.
# ---------------------------------------------------------------------------

_CB_LOCK = threading.Lock()
_CB_SEQ = 0
_CB_REGISTRY: dict[int, list[object]] = {}


def _register_context(obj: object) -> int:
    global _CB_SEQ
    with _CB_LOCK:
        _CB_SEQ += 1
        token = _CB_SEQ
        _CB_REGISTRY[token] = [1, obj]
        return token


def _retain_token(token: int) -> None:
    if not token:
        return
    with _CB_LOCK:
        entry = _CB_REGISTRY.get(token)
        if entry is not None:
            entry[0] = int(entry[0]) + 1


def _release_token(token: int) -> None:
    if not token:
        return
    with _CB_LOCK:
        entry = _CB_REGISTRY.get(token)
        if entry is None:
            return
        remaining = int(entry[0]) - 1
        if remaining <= 0:
            _CB_REGISTRY.pop(token, None)
        else:
            entry[0] = remaining


def _lookup_context(ctx: int | None) -> object | None:
    if not ctx:
        return None
    with _CB_LOCK:
        entry = _CB_REGISTRY.get(int(ctx))
        return entry[1] if entry is not None else None


def _active_callback_count() -> int:
    """Return the count of currently retained callback contexts (for testing)."""
    with _CB_LOCK:
        return len(_CB_REGISTRY)


def _as_exact_bytes(value: object, expected_len: int) -> bytes | None:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        return None
    mv = memoryview(value)
    if mv.ndim != 1 or mv.itemsize != 1:
        mv = mv.cast("B")
    if len(mv) != expected_len:
        return None
    return mv.tobytes()


# ---------------------------------------------------------------------------
# Static module-level CFUNCTYPE trampolines (never garbage-collected).
# ---------------------------------------------------------------------------


def _cb_retain(ctx: int | None) -> None:
    try:
        if ctx:
            _retain_token(int(ctx))
    except BaseException:
        pass


def _cb_release(ctx: int | None) -> None:
    try:
        if ctx:
            _release_token(int(ctx))
    except BaseException:
        pass


def _cb_ks_public(ctx: int | None, salt_ptr: int | None, out32_ptr: int | None) -> bool:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, KeyStore) or not out32_ptr:
            return False
        salt = ctypes.string_at(salt_ptr, 16) if salt_ptr else None
        raw = _as_exact_bytes(obj._public_key(salt), 32)
        if raw is None:
            return False
        ctypes.memmove(out32_ptr, raw, 32)
        return True
    except BaseException:
        return False


def _cb_ks_agree(
    ctx: int | None,
    salt_ptr: int | None,
    public32_ptr: int | None,
    peer32_ptr: int | None,
    out32_ptr: int | None,
) -> bool:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, KeyStore) or not public32_ptr or not peer32_ptr or not out32_ptr:
            return False
        salt = ctypes.string_at(salt_ptr, 16) if salt_ptr else None
        public32 = ctypes.string_at(public32_ptr, 32)
        peer32 = ctypes.string_at(peer32_ptr, 32)
        raw = _as_exact_bytes(obj._agree(salt, public32, peer32), 32)
        if raw is None:
            return False
        ctypes.memmove(out32_ptr, raw, 32)
        return True
    except BaseException:
        return False


def _cb_ext_load(ctx: int | None, out_ptr: int | None, capacity: int) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, _BoundExtensions):
            return -1
        return obj._handle_load(False, out_ptr, int(capacity))
    except BaseException:
        return -1


def _cb_ext_commit(ctx: int | None, data_ptr: int | None, length: int) -> bool:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, _BoundExtensions) or obj.ext._commit is None:
            return False
        n = int(length)
        payload = ctypes.string_at(data_ptr, n) if (data_ptr and n > 0) else b""
        return bool(obj.ext._commit(payload))
    except BaseException:
        return False


def _cb_ext_allow(
    ctx: int | None,
    peer_ptr: bytes | None,
    name_ptr: bytes | None,
    kind: int,
) -> bool:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, _BoundExtensions) or obj.ext._allow is None:
            return True
        if peer_ptr is None or name_ptr is None:
            return False
        peer = peer_ptr.decode("utf-8")
        name = name_ptr.decode("utf-8")
        kind_val: ChannelKind | int
        try:
            kind_val = ChannelKind(int(kind))
        except ValueError:
            kind_val = int(kind)
        return bool(obj.ext._allow(peer, name, kind_val))
    except BaseException:
        return False


def _cb_ext_load_dir(ctx: int | None, out_ptr: int | None, capacity: int) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, _BoundExtensions):
            return -1
        return obj._handle_load(True, out_ptr, int(capacity))
    except BaseException:
        return -1


def _cb_ext_commit_dir(ctx: int | None, data_ptr: int | None, length: int) -> bool:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, _BoundExtensions) or obj.ext._commit_directory is None:
            return False
        n = int(length)
        payload = ctypes.string_at(data_ptr, n) if (data_ptr and n > 0) else b""
        return bool(obj.ext._commit_directory(payload))
    except BaseException:
        return False


_TRAMPOLINE_RETAIN = LIFETIME_CB(_cb_retain)
_TRAMPOLINE_RELEASE = LIFETIME_CB(_cb_release)
_TRAMPOLINE_KS_PUBLIC = KEYSTORE_PUBLIC_CB(_cb_ks_public)
_TRAMPOLINE_KS_AGREE = KEYSTORE_AGREE_CB(_cb_ks_agree)
_TRAMPOLINE_EXT_LOAD = EXT_READ_CB(_cb_ext_load)
_TRAMPOLINE_EXT_COMMIT = EXT_WRITE_CB(_cb_ext_commit)
_TRAMPOLINE_EXT_ALLOW = EXT_ALLOW_CB(_cb_ext_allow)
_TRAMPOLINE_EXT_LOAD_DIR = EXT_READ_CB(_cb_ext_load_dir)
_TRAMPOLINE_EXT_COMMIT_DIR = EXT_WRITE_CB(_cb_ext_commit_dir)


# ---------------------------------------------------------------------------
# Public KeyStore and Extensions types
# ---------------------------------------------------------------------------


class KeyStore:
    """Delegated or hardware-backed X25519 static key store (`LeyNetKeyStore`).

    All callbacks must be thread-safe, bounded, and non-reentrant:

    - ``public_key(salt16: bytes | None) -> bytes``: returns the 32-byte X25519
      public key for the root slot (``salt16 is None``) or a 16-byte profile salt.
    - ``agree(salt16: bytes | None, public32: bytes, peer32: bytes) -> bytes``:
      verifies that ``public32`` matches the selected slot and returns the raw
      32-byte X25519 Diffie-Hellman output without exposing private material.
    - ``hardware``: set ``True`` only if keys cannot leave hardware protection.
    """

    def __init__(
        self,
        public_key: Callable[[bytes | None], bytes | bytearray | memoryview],
        agree: Callable[[bytes | None, bytes, bytes], bytes | bytearray | memoryview],
        *,
        hardware: bool = False,
    ) -> None:
        if not callable(public_key) or not callable(agree):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "KeyStore requires callable public_key and agree hooks.",
            )
        self._public_key = public_key
        self._agree = agree
        self.hardware = bool(hardware)

    def _to_c_table(self) -> tuple[LeyNetKeyStore, int]:
        token = _register_context(self)
        table = LeyNetKeyStore()
        table.size = ctypes.sizeof(LeyNetKeyStore)
        table.context = ctypes.c_void_p(token)
        table.retain = _TRAMPOLINE_RETAIN
        table.release = _TRAMPOLINE_RELEASE
        table.public_key = _TRAMPOLINE_KS_PUBLIC
        table.agree = _TRAMPOLINE_KS_AGREE
        table.hardware = self.hardware
        return table, token

    def check(self, salts: Sequence[bytes | bytearray | memoryview] = ()) -> None:
        """Exercise root and up to 7 distinct 16-byte profile salts via `leynet_key_store_check`."""
        check_key_store(self, salts=salts)


def check_key_store(
    key_store: KeyStore,
    salts: Sequence[bytes | bytearray | memoryview] = (),
) -> None:
    """Validate a :class:`KeyStore` without networking via `leynet_key_store_check`."""
    if not isinstance(key_store, KeyStore):
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            "key_store must be a KeyStore instance.",
        )
    salt_bytes = bytearray()
    for salt in salts:
        raw = _as_exact_bytes(salt, 16)
        if raw is None:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Each key store salt must be exactly 16 bytes.",
            )
        salt_bytes.extend(raw)

    count = len(salts)
    buf = (ctypes.c_uint8 * len(salt_bytes)).from_buffer_copy(salt_bytes) if count else None
    salts_ptr = ctypes.c_void_p(ctypes.addressof(buf)) if buf is not None else ctypes.c_void_p(0)

    lib = get_lib()
    table, token = key_store._to_c_table()
    try:
        status = lib.leynet_key_store_check(ctypes.byref(table), salts_ptr, count)
        check_status(lib, status)
    finally:
        _release_token(token)


class _BoundExtensions:
    """Per-network retained wrapper keeping two-phase load buffers thread-safe."""

    def __init__(self, ext: Extensions) -> None:
        self.ext = ext
        self._lock = threading.Lock()
        self._pending_load: bytes | None = None
        self._pending_dir: bytes | None = None

    def _handle_load(self, directory: bool, out_ptr: int | None, capacity: int) -> int:
        loader = self.ext._load_directory if directory else self.ext._load
        if loader is None:
            return -1
        with self._lock:
            if not out_ptr or capacity == 0:
                data = loader()
                if data is None:
                    if directory:
                        self._pending_dir = None
                    else:
                        self._pending_load = None
                    return 0
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    return -1
                raw = bytes(data)
                if len(raw) == 0:
                    if directory:
                        self._pending_dir = None
                    else:
                        self._pending_load = None
                    return 0
                if directory:
                    self._pending_dir = raw
                else:
                    self._pending_load = raw
                return len(raw)

            if directory:
                cached = self._pending_dir
                self._pending_dir = None
            else:
                cached = self._pending_load
                self._pending_load = None

            if cached is None:
                data = loader()
                if data is None:
                    return 0
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    return -1
                cached = bytes(data)

            if len(cached) > capacity:
                return -1
            if cached:
                ctypes.memmove(out_ptr, cached, len(cached))
            return len(cached)


class Extensions:
    """Application storage and channel-policy callbacks (`LeyNetExtensions`).

    Supply ``load`` and ``commit`` together (with ``directory=None`` on
    :class:`~leynet.Network`) for custom encrypted/database-backed profile
    storage. Optionally supply ``load_directory`` and ``commit_directory``
    together to persist a member's copy of the owner directory, and ``allow``
    to add custom per-channel access policy checks.
    """

    def __init__(
        self,
        *,
        load: Callable[[], bytes | bytearray | memoryview | None] | None = None,
        commit: Callable[[bytes], bool] | None = None,
        allow: Callable[[str, str, ChannelKind | int], bool] | None = None,
        load_directory: Callable[[], bytes | bytearray | memoryview | None] | None = None,
        commit_directory: Callable[[bytes], bool] | None = None,
    ) -> None:
        if (load is None) != (commit is None):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Extensions load and commit must both be provided or both omitted.",
            )
        if (load_directory is None) != (commit_directory is None):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Extensions load_directory and commit_directory must both be provided or both omitted.",
            )
        if load_directory is not None and load is None:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Extensions load_directory/commit_directory requires load/commit.",
            )
        for name, fn in (
            ("load", load),
            ("commit", commit),
            ("allow", allow),
            ("load_directory", load_directory),
            ("commit_directory", commit_directory),
        ):
            if fn is not None and not callable(fn):
                raise LeyNetError(
                    Status.INVALID_ARGUMENT,
                    "invalid_argument",
                    f"Extensions {name} must be callable.",
                )

        self._load = load
        self._commit = commit
        self._allow = allow
        self._load_directory = load_directory
        self._commit_directory = commit_directory

    @property
    def has_storage(self) -> bool:
        return self._load is not None

    def _to_c_table(self) -> tuple[LeyNetExtensions, int]:
        bound = _BoundExtensions(self)
        token = _register_context(bound)
        table = LeyNetExtensions()
        table.size = ctypes.sizeof(LeyNetExtensions)
        table.context = ctypes.c_void_p(token)
        table.retain = _TRAMPOLINE_RETAIN
        table.release = _TRAMPOLINE_RELEASE
        table.load = _TRAMPOLINE_EXT_LOAD if self._load is not None else EXT_READ_CB()
        table.commit = _TRAMPOLINE_EXT_COMMIT if self._commit is not None else EXT_WRITE_CB()
        table.allow = _TRAMPOLINE_EXT_ALLOW if self._allow is not None else EXT_ALLOW_CB()
        table.load_directory = (
            _TRAMPOLINE_EXT_LOAD_DIR if self._load_directory is not None else EXT_READ_CB()
        )
        table.commit_directory = (
            _TRAMPOLINE_EXT_COMMIT_DIR if self._commit_directory is not None else EXT_WRITE_CB()
        )
        return table, token


def _write_utf8_buf(text: str | None, out_ptr: int | None, capacity: int) -> int:
    if not text:
        return 0
    raw = text.encode("utf-8")
    if len(raw) > capacity or not out_ptr:
        return -1
    ctypes.memmove(out_ptr, raw, len(raw))
    return len(raw)


def _cb_netio_valid(ctx: int | None) -> bool:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, NetworkIo):
            return False
        return bool(obj._valid())
    except BaseException:
        return False


def _cb_netio_resolve(
    ctx: int | None,
    host_ptr: bytes | None,
    port: int,
    out_ptr: int | None,
    capacity: int,
) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, NetworkIo) or host_ptr is None:
            return -1
        host = host_ptr.decode("utf-8", errors="strict")
        addrs = obj._resolve(host, int(port))
        if isinstance(addrs, str):
            text = addrs
        else:
            text = "\n".join(str(a) for a in addrs)
        return _write_utf8_buf(text, out_ptr, int(capacity))
    except BaseException:
        return -1


def _cb_netio_bind_udp(ctx: int | None, addr_ptr: bytes | None) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, NetworkIo) or addr_ptr is None:
            return -1
        addr = addr_ptr.decode("utf-8", errors="strict")
        fd = int(obj._bind_udp(addr))
        return fd if fd >= 0 else -1
    except BaseException:
        return -1


def _cb_netio_connect_tcp(ctx: int | None, addr_ptr: bytes | None, timeout_ms: int) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, NetworkIo) or addr_ptr is None:
            return -1
        addr = addr_ptr.decode("utf-8", errors="strict")
        fd = int(obj._connect_tcp(addr, int(timeout_ms)))
        return fd if fd >= 0 else -1
    except BaseException:
        return -1


def _cb_netio_local_ipv4(ctx: int | None, out_ptr: int | None, capacity: int) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, NetworkIo) or obj._local_ipv4 is None:
            return 0
        return _write_utf8_buf(obj._local_ipv4(), out_ptr, int(capacity))
    except BaseException:
        return 0


def _cb_netio_local_ipv6(ctx: int | None, out_ptr: int | None, capacity: int) -> int:
    try:
        obj = _lookup_context(ctx)
        if not isinstance(obj, NetworkIo) or obj._local_ipv6 is None:
            return 0
        return _write_utf8_buf(obj._local_ipv6(), out_ptr, int(capacity))
    except BaseException:
        return 0


_TRAMPOLINE_NETIO_VALID = NETIO_VALID_CB(_cb_netio_valid)
_TRAMPOLINE_NETIO_RESOLVE = NETIO_RESOLVE_CB(_cb_netio_resolve)
_TRAMPOLINE_NETIO_BIND_UDP = NETIO_BIND_UDP_CB(_cb_netio_bind_udp)
_TRAMPOLINE_NETIO_CONNECT_TCP = NETIO_CONNECT_TCP_CB(_cb_netio_connect_tcp)
_TRAMPOLINE_NETIO_LOCAL_IPV4 = NETIO_LOCAL_IP_CB(_cb_netio_local_ipv4)
_TRAMPOLINE_NETIO_LOCAL_IPV6 = NETIO_LOCAL_IP_CB(_cb_netio_local_ipv6)


class NetworkIo:
    """Interface-scoped socket & DNS provider callbacks (`LeyNetNetworkIo`).

    Pass to :class:`~leynet.Network` or :meth:`~leynet.Network.migrate` to bind
    LeyNet to a specific network generation. ``bind_udp`` and ``connect_tcp``
    return an owned OS socket handle (duplicated fd on Unix, SOCKET on Windows)
    whose ownership transfers to LeyNet, or ``-1`` on error.
    """

    def __init__(
        self,
        *,
        valid: Callable[[], bool],
        resolve: Callable[[str, int], Sequence[str] | str],
        bind_udp: Callable[[str], int],
        connect_tcp: Callable[[str, int], int],
        local_ipv4: Callable[[], str | None] | None = None,
        local_ipv6: Callable[[], str | None] | None = None,
    ) -> None:
        for name, fn in (
            ("valid", valid),
            ("resolve", resolve),
            ("bind_udp", bind_udp),
            ("connect_tcp", connect_tcp),
        ):
            if not callable(fn):
                raise LeyNetError(
                    Status.INVALID_ARGUMENT,
                    "invalid_argument",
                    f"NetworkIo {name} must be callable.",
                )
        for name, fn in (("local_ipv4", local_ipv4), ("local_ipv6", local_ipv6)):
            if fn is not None and not callable(fn):
                raise LeyNetError(
                    Status.INVALID_ARGUMENT,
                    "invalid_argument",
                    f"NetworkIo {name} must be callable.",
                )
        self._valid = valid
        self._resolve = resolve
        self._bind_udp = bind_udp
        self._connect_tcp = connect_tcp
        self._local_ipv4 = local_ipv4
        self._local_ipv6 = local_ipv6

    def _to_c_table(self) -> tuple[LeyNetNetworkIo, int]:
        token = _register_context(self)
        table = LeyNetNetworkIo()
        table.size = ctypes.sizeof(LeyNetNetworkIo)
        table.context = ctypes.c_void_p(token)
        table.retain = _TRAMPOLINE_RETAIN
        table.release = _TRAMPOLINE_RELEASE
        table.valid = _TRAMPOLINE_NETIO_VALID
        table.resolve = _TRAMPOLINE_NETIO_RESOLVE
        table.bind_udp = _TRAMPOLINE_NETIO_BIND_UDP
        table.connect_tcp = _TRAMPOLINE_NETIO_CONNECT_TCP
        table.local_ipv4 = (
            _TRAMPOLINE_NETIO_LOCAL_IPV4 if self._local_ipv4 is not None else NETIO_LOCAL_IP_CB()
        )
        table.local_ipv6 = (
            _TRAMPOLINE_NETIO_LOCAL_IPV6 if self._local_ipv6 is not None else NETIO_LOCAL_IP_CB()
        )
        return table, token
