"""Low-level ctypes loader, C ABI struct definitions, and handle guards for `libleynet_ffi`."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from ctypes import util as ctypes_util
import os
from pathlib import Path
import sys
import threading
from typing import Callable, Iterator

from .errors import LeyNetError, Status

# ---------------------------------------------------------------------------
# C ABI structures matching crates/leynet-ffi/include/leynet.h
# ---------------------------------------------------------------------------


LIFETIME_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
KEYSTORE_PUBLIC_CB = ctypes.CFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
)
KEYSTORE_AGREE_CB = ctypes.CFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
)
EXT_READ_CB = ctypes.CFUNCTYPE(
    ctypes.c_int64,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
)
EXT_WRITE_CB = ctypes.CFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
)
EXT_ALLOW_CB = ctypes.CFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_uint8,
)
NETIO_VALID_CB = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p)
NETIO_RESOLVE_CB = ctypes.CFUNCTYPE(
    ctypes.c_int64,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_uint16,
    ctypes.c_void_p,
    ctypes.c_size_t,
)
NETIO_BIND_UDP_CB = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_char_p)
NETIO_CONNECT_TCP_CB = ctypes.CFUNCTYPE(
    ctypes.c_ssize_t,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_uint32,
)
NETIO_LOCAL_IP_CB = ctypes.CFUNCTYPE(
    ctypes.c_int64,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
)


class LeyNetKeyStore(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetKeyStore` in `leynet.h`."""

    _fields_ = [
        ("size", ctypes.c_size_t),
        ("context", ctypes.c_void_p),
        ("retain", LIFETIME_CB),
        ("release", LIFETIME_CB),
        ("public_key", KEYSTORE_PUBLIC_CB),
        ("agree", KEYSTORE_AGREE_CB),
        ("hardware", ctypes.c_bool),
    ]


class LeyNetExtensions(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetExtensions` in `leynet.h`."""

    _fields_ = [
        ("size", ctypes.c_size_t),
        ("context", ctypes.c_void_p),
        ("retain", LIFETIME_CB),
        ("release", LIFETIME_CB),
        ("load", EXT_READ_CB),
        ("commit", EXT_WRITE_CB),
        ("allow", EXT_ALLOW_CB),
        ("load_directory", EXT_READ_CB),
        ("commit_directory", EXT_WRITE_CB),
    ]


class LeyNetNetworkIo(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetNetworkIo` in `leynet.h`."""

    _fields_ = [
        ("size", ctypes.c_size_t),
        ("context", ctypes.c_void_p),
        ("retain", LIFETIME_CB),
        ("release", LIFETIME_CB),
        ("valid", NETIO_VALID_CB),
        ("resolve", NETIO_RESOLVE_CB),
        ("bind_udp", NETIO_BIND_UDP_CB),
        ("connect_tcp", NETIO_CONNECT_TCP_CB),
        ("local_ipv4", NETIO_LOCAL_IP_CB),
        ("local_ipv6", NETIO_LOCAL_IP_CB),
    ]


class LeyNetOptions(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetOptions` in `leynet.h`."""

    _fields_ = [
        ("size", ctypes.c_size_t),
        ("secret32", ctypes.c_void_p),
        ("keys", ctypes.c_void_p),
        ("app_namespace", ctypes.c_char_p),
        ("directory", ctypes.c_char_p),
        ("meeting", ctypes.c_char_p),
        ("config_json", ctypes.c_char_p),
        ("extensions", ctypes.c_void_p),
        ("network_io", ctypes.c_void_p),
        ("profile", ctypes.c_uint8),
        ("wrapped", ctypes.c_bool),
        ("require_protection", ctypes.c_uint8),
    ]


class LeyNetChannelOptions(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetChannelOptions` in `leynet.h`."""

    _fields_ = [
        ("size", ctypes.c_size_t),
        ("peer", ctypes.c_char_p),
        ("name", ctypes.c_char_p),
        ("stream", ctypes.c_uint32),
        ("ttl_ms", ctypes.c_uint32),
        ("timeout_ms", ctypes.c_uint32),
        ("mode", ctypes.c_uint8),
        ("priority", ctypes.c_uint8),
        ("service", ctypes.c_bool),
        ("passive", ctypes.c_bool),
    ]


class LeyNetTransferOptions(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetTransferOptions` in `leynet.h`."""

    _fields_ = [
        ("size", ctypes.c_size_t),
        ("peer", ctypes.c_char_p),
        ("name", ctypes.c_char_p),
        ("path", ctypes.c_char_p),
        ("key", ctypes.c_char_p),
        ("limit", ctypes.c_uint64),
        ("receive", ctypes.c_bool),
        ("attempts", ctypes.c_uint8),
        ("reconcile", ctypes.c_bool),
    ]


class LeyNetTransferReceipt(ctypes.Structure):
    """Exact ctypes layout for `struct LeyNetTransferReceipt` in `leynet.h`."""

    _fields_ = [
        ("bytes", ctypes.c_uint64),
        ("resumed_from", ctypes.c_uint64),
        ("sha256", ctypes.c_uint8 * 32),
    ]


# ---------------------------------------------------------------------------
# Library discovery and loading
# ---------------------------------------------------------------------------

_LIB_LOCK = threading.Lock()
_LIB: ctypes.CDLL | None = None


def _platform_library_names() -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("libleynet_ffi.dylib",)
    if sys.platform == "win32":
        return ("leynet_ffi.dll", "libleynet_ffi.dll")
    return ("libleynet_ffi.so",)


def _candidate_library_paths() -> list[Path]:
    names = _platform_library_names()
    candidates: list[Path] = []

    here = Path(__file__).resolve()
    search_dirs: list[Path] = []

    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        target_root = Path(cargo_target).expanduser()
        search_dirs.extend([target_root / "debug", target_root / "release"])

    # Package-local directory (for wheel/SDK installs)
    search_dirs.append(here.parent)
    search_dirs.append(here.parent / "lib")

    # Standard LeyNet workspace layout: crates/leynet-ffi/python/leynet/_native.py
    if len(here.parents) >= 5:
        workspace_root = here.parents[4]
        search_dirs.extend(
            [
                workspace_root / "target" / "debug",
                workspace_root / "target" / "release",
            ]
        )

    cwd = Path.cwd()
    search_dirs.extend([cwd / "target" / "debug", cwd / "target" / "release"])

    if sys.platform == "darwin":
        search_dirs.extend([Path("/opt/homebrew/lib"), Path("/usr/local/lib")])
    elif sys.platform != "win32":
        search_dirs.extend([Path("/usr/local/lib"), Path("/usr/lib")])

    seen: set[Path] = set()
    for directory in search_dirs:
        for name in names:
            path = directory / name
            if path not in seen:
                seen.add(path)
                candidates.append(path)
    return candidates


def _configure_signatures(lib: ctypes.CDLL) -> None:
    c_void_p = ctypes.c_void_p
    c_char_p = ctypes.c_char_p
    c_int = ctypes.c_int
    c_uint8 = ctypes.c_uint8
    c_uint16 = ctypes.c_uint16
    c_uint32 = ctypes.c_uint32
    c_uint64 = ctypes.c_uint64
    c_size_t = ctypes.c_size_t
    c_bool = ctypes.c_bool
    ptr_void_p = ctypes.POINTER(c_void_p)
    ptr_uint8 = ctypes.POINTER(c_uint8)
    ptr_uint32 = ctypes.POINTER(c_uint32)
    ptr_uint64 = ctypes.POINTER(c_uint64)
    ptr_size_t = ctypes.POINTER(c_size_t)

    # Diagnostics & memory management
    lib.leynet_version.argtypes = []
    lib.leynet_version.restype = c_char_p

    lib.leynet_status_name.argtypes = [c_int]
    lib.leynet_status_name.restype = c_char_p

    lib.leynet_last_error.argtypes = []
    lib.leynet_last_error.restype = c_char_p

    lib.leynet_string_free.argtypes = [c_void_p]
    lib.leynet_string_free.restype = None

    lib.leynet_bytes_free.argtypes = [c_void_p, c_size_t]
    lib.leynet_bytes_free.restype = None

    lib.leynet_code_free.argtypes = [c_void_p]
    lib.leynet_code_free.restype = None

    lib.leynet_contact_validate.argtypes = [c_char_p]
    lib.leynet_contact_validate.restype = c_int

    lib.leynet_code_format.argtypes = [c_char_p, c_uint8, ptr_void_p]
    lib.leynet_code_format.restype = c_int

    lib.leynet_key_store_check.argtypes = [
        ctypes.POINTER(LeyNetKeyStore),
        c_void_p,
        c_size_t,
    ]
    lib.leynet_key_store_check.restype = c_int

    # Network lifecycle, pairing, membership, health & diagnostics
    lib.leynet_network_create.argtypes = [ctypes.POINTER(LeyNetOptions), ptr_void_p]
    lib.leynet_network_create.restype = c_int

    lib.leynet_network_invite.argtypes = [c_void_p, c_uint8, ptr_void_p]
    lib.leynet_network_invite.restype = c_int

    lib.leynet_network_accept.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_accept.restype = c_int

    lib.leynet_network_cancel_invite.argtypes = [c_void_p]
    lib.leynet_network_cancel_invite.restype = c_int

    lib.leynet_network_pair.argtypes = [c_void_p, c_char_p, ptr_void_p]
    lib.leynet_network_pair.restype = c_int

    lib.leynet_network_owner.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_owner.restype = c_int

    lib.leynet_network_snapshot.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_snapshot.restype = c_int

    lib.leynet_network_health.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_health.restype = c_int

    lib.leynet_network_diagnostics.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_diagnostics.restype = c_int

    lib.leynet_network_pressure.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_pressure.restype = c_int

    lib.leynet_network_contact_card.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_contact_card.restype = c_int

    lib.leynet_network_set_member.argtypes = [c_void_p, c_char_p, c_char_p, c_uint8]
    lib.leynet_network_set_member.restype = c_int

    lib.leynet_network_revoke.argtypes = [c_void_p, c_char_p]
    lib.leynet_network_revoke.restype = c_int

    lib.leynet_network_allow_reenrollment.argtypes = [c_void_p, c_char_p]
    lib.leynet_network_allow_reenrollment.restype = c_int

    lib.leynet_network_revoked.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_revoked.restype = c_int

    lib.leynet_network_forget.argtypes = [c_void_p, c_char_p]
    lib.leynet_network_forget.restype = c_int

    lib.leynet_network_lifecycle.argtypes = [c_void_p, c_uint8]
    lib.leynet_network_lifecycle.restype = c_int

    lib.leynet_network_shutdown.argtypes = [c_void_p]
    lib.leynet_network_shutdown.restype = c_int

    lib.leynet_network_free.argtypes = [c_void_p]
    lib.leynet_network_free.restype = None

    # Channels & listeners
    lib.leynet_messages_open.argtypes = [
        c_void_p,
        ctypes.POINTER(LeyNetChannelOptions),
        ptr_void_p,
    ]
    lib.leynet_messages_open.restype = c_int

    lib.leynet_messages_send.argtypes = [c_void_p, c_uint32, c_void_p, c_size_t, c_uint32]
    lib.leynet_messages_send.restype = c_int

    lib.leynet_messages_queue.argtypes = [c_void_p, c_uint32, c_void_p, c_size_t]
    lib.leynet_messages_queue.restype = c_int

    lib.leynet_messages_flush.argtypes = [c_void_p, c_uint32]
    lib.leynet_messages_flush.restype = c_int

    lib.leynet_messages_receive.argtypes = [
        c_void_p,
        c_uint32,
        ptr_uint32,
        ptr_void_p,
        ptr_size_t,
    ]
    lib.leynet_messages_receive.restype = c_int

    lib.leynet_messages_stats.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_messages_stats.restype = c_int

    lib.leynet_messages_peer.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_messages_peer.restype = c_int

    lib.leynet_messages_cancel.argtypes = [c_void_p]
    lib.leynet_messages_cancel.restype = c_int

    lib.leynet_messages_free.argtypes = [c_void_p]
    lib.leynet_messages_free.restype = None

    lib.leynet_listener_open.argtypes = [c_void_p, c_char_p, c_char_p, ptr_void_p]
    lib.leynet_listener_open.restype = c_int

    lib.leynet_listener_accept.argtypes = [c_void_p, c_bool, c_uint32, ptr_void_p]
    lib.leynet_listener_accept.restype = c_int

    lib.leynet_listener_free.argtypes = [c_void_p]
    lib.leynet_listener_free.restype = None

    # File transfers
    lib.leynet_transfer_create.argtypes = []
    lib.leynet_transfer_create.restype = c_void_p

    lib.leynet_transfer_command.argtypes = [c_void_p, c_uint8]
    lib.leynet_transfer_command.restype = c_int

    lib.leynet_transfer_progress.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_transfer_progress.restype = c_int

    lib.leynet_transfer_run.argtypes = [
        c_void_p,
        c_void_p,
        ctypes.POINTER(LeyNetTransferOptions),
        ctypes.POINTER(LeyNetTransferReceipt),
    ]
    lib.leynet_transfer_run.restype = c_int

    lib.leynet_transfer_free.argtypes = [c_void_p]
    lib.leynet_transfer_free.restype = None

    # Streaming RPC services & calls
    lib.leynet_service_open.argtypes = [c_void_p, c_char_p, c_char_p, c_bool, c_uint32, ptr_void_p]
    lib.leynet_service_open.restype = c_int

    lib.leynet_serve.argtypes = [c_void_p, c_char_p, c_char_p, ptr_void_p]
    lib.leynet_serve.restype = c_int

    lib.leynet_service_call.argtypes = [c_void_p, c_void_p, c_size_t, c_uint32, ptr_void_p]
    lib.leynet_service_call.restype = c_int

    lib.leynet_service_accept.argtypes = [c_void_p, c_uint32, ptr_void_p]
    lib.leynet_service_accept.restype = c_int

    lib.leynet_service_free.argtypes = [c_void_p]
    lib.leynet_service_free.restype = None

    lib.leynet_call_peer.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_call_peer.restype = c_int

    lib.leynet_call_next.argtypes = [c_void_p, ptr_void_p, ptr_size_t]
    lib.leynet_call_next.restype = c_int

    lib.leynet_call_reply.argtypes = [c_void_p, c_void_p, c_size_t, c_bool]
    lib.leynet_call_reply.restype = c_int

    lib.leynet_call_cancel.argtypes = [c_void_p]
    lib.leynet_call_cancel.restype = c_int

    lib.leynet_call_free.argtypes = [c_void_p]
    lib.leynet_call_free.restype = None

    # Event subscriptions
    lib.leynet_events_open.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_events_open.restype = c_int

    lib.leynet_events_next.argtypes = [c_void_p, c_uint32, ptr_void_p]
    lib.leynet_events_next.restype = c_int

    lib.leynet_events_free.argtypes = [c_void_p]
    lib.leynet_events_free.restype = None

    # Enrollment review, trustees, delegation & owner succession
    lib.leynet_network_review.argtypes = [c_void_p, ptr_void_p, ptr_uint8, ptr_void_p]
    lib.leynet_network_review.restype = c_int

    lib.leynet_approval_confirm.argtypes = [c_void_p, c_uint8, c_char_p, ptr_void_p]
    lib.leynet_approval_confirm.restype = c_int

    lib.leynet_approval_free.argtypes = [c_void_p]
    lib.leynet_approval_free.restype = None

    lib.leynet_network_pending.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_pending.restype = c_int

    lib.leynet_network_reconcile.argtypes = [c_void_p, c_char_p, c_uint32]
    lib.leynet_network_reconcile.restype = c_int

    lib.leynet_network_bind_device.argtypes = [c_void_p, c_char_p, c_char_p, c_bool]
    lib.leynet_network_bind_device.restype = c_int

    lib.leynet_network_account_peer.argtypes = [c_void_p, c_char_p, ptr_void_p]
    lib.leynet_network_account_peer.restype = c_int

    lib.leynet_network_devices.argtypes = [c_void_p, c_char_p, ptr_void_p]
    lib.leynet_network_devices.restype = c_int

    lib.leynet_network_vote.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_uint8,
        c_char_p,
        c_uint32,
    ]
    lib.leynet_network_vote.restype = c_int

    lib.leynet_network_retire_owner.argtypes = [c_void_p, c_char_p]
    lib.leynet_network_retire_owner.restype = c_int

    lib.leynet_network_assume_ownership.argtypes = [c_void_p, c_char_p]
    lib.leynet_network_assume_ownership.restype = c_int

    lib.leynet_network_follow_owner.argtypes = [c_void_p, c_char_p, c_char_p]
    lib.leynet_network_follow_owner.restype = c_int

    # Groups
    lib.leynet_group_open.argtypes = [c_void_p, c_char_p, c_char_p, ptr_void_p]
    lib.leynet_group_open.restype = c_int

    lib.leynet_group_send.argtypes = [c_void_p, c_void_p, c_size_t, ptr_void_p]
    lib.leynet_group_send.restype = c_int

    lib.leynet_group_cancel.argtypes = [c_void_p]
    lib.leynet_group_cancel.restype = c_int

    lib.leynet_group_free.argtypes = [c_void_p]
    lib.leynet_group_free.restype = None

    # Durable topics & subscribers
    lib.leynet_topic_start.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_uint64,
        c_char_p,
        ptr_void_p,
    ]
    lib.leynet_topic_start.restype = c_int

    lib.leynet_topic_lag.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_topic_lag.restype = c_int

    lib.leynet_topic_evict.argtypes = [c_void_p, c_char_p]
    lib.leynet_topic_evict.restype = c_int

    lib.leynet_topic_advance.argtypes = [c_void_p, c_char_p, c_uint32, ptr_uint64]
    lib.leynet_topic_advance.restype = c_int

    lib.leynet_topic_free.argtypes = [c_void_p]
    lib.leynet_topic_free.restype = None

    lib.leynet_subscriber_open.argtypes = [c_void_p, c_char_p, c_char_p, c_uint64, ptr_void_p]
    lib.leynet_subscriber_open.restype = c_int

    lib.leynet_subscriber_publish.argtypes = [
        c_void_p,
        c_char_p,
        c_void_p,
        c_size_t,
        ptr_uint64,
    ]
    lib.leynet_subscriber_publish.restype = c_int

    lib.leynet_subscriber_next.argtypes = [
        c_void_p,
        ptr_uint64,
        ptr_void_p,
        ptr_uint64,
        ptr_void_p,
        ptr_size_t,
    ]
    lib.leynet_subscriber_next.restype = c_int

    lib.leynet_subscriber_acknowledge.argtypes = [c_void_p, c_uint64]
    lib.leynet_subscriber_acknowledge.restype = c_int

    lib.leynet_subscriber_reconcile.argtypes = [c_void_p, c_char_p, c_uint64, ptr_uint64]
    lib.leynet_subscriber_reconcile.restype = c_int

    lib.leynet_subscriber_free.argtypes = [c_void_p]
    lib.leynet_subscriber_free.restype = None

    # Recovery, inventory, resources & durable reducers
    lib.leynet_network_unresolved.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_unresolved.restype = c_int

    lib.leynet_network_resume_safe.argtypes = [c_void_p, c_uint32, ptr_void_p]
    lib.leynet_network_resume_safe.restype = c_int

    lib.leynet_network_inventory.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_inventory.restype = c_int

    lib.leynet_network_resources.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_network_resources.restype = c_int

    lib.leynet_network_archive_limit.argtypes = [c_void_p, c_uint32]
    lib.leynet_network_archive_limit.restype = c_int

    lib.leynet_recovery_watch.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_recovery_watch.restype = c_int

    lib.leynet_recovery_wait.argtypes = [c_void_p, c_uint32]
    lib.leynet_recovery_wait.restype = c_int

    lib.leynet_recovery_cancel.argtypes = [c_void_p]
    lib.leynet_recovery_cancel.restype = None

    lib.leynet_recovery_watch_free.argtypes = [c_void_p]
    lib.leynet_recovery_watch_free.restype = None

    lib.leynet_recovery_stage.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_char_p,
        c_void_p,
        c_size_t,
    ]
    lib.leynet_recovery_stage.restype = c_int

    lib.leynet_recovery_deliver.argtypes = [c_void_p, c_char_p, c_void_p, ptr_void_p]
    lib.leynet_recovery_deliver.restype = c_int

    lib.leynet_recovery_reconcile.argtypes = [c_void_p, c_char_p, c_char_p, c_uint8]
    lib.leynet_recovery_reconcile.restype = c_int

    lib.leynet_recovery_abandon.argtypes = [c_void_p, c_char_p]
    lib.leynet_recovery_abandon.restype = c_int

    lib.leynet_recovery_retire.argtypes = [c_void_p, c_char_p]
    lib.leynet_recovery_retire.restype = c_int

    lib.leynet_recovery_archive.argtypes = [c_void_p, c_char_p]
    lib.leynet_recovery_archive.restype = c_int

    lib.leynet_service_submit.argtypes = [
        c_void_p,
        c_char_p,
        c_void_p,
        c_size_t,
        c_uint32,
        ptr_void_p,
    ]
    lib.leynet_service_submit.restype = c_int

    lib.leynet_service_commit.argtypes = [
        c_void_p,
        c_uint64,
        c_void_p,
        c_size_t,
        c_uint32,
        ptr_void_p,
    ]
    lib.leynet_service_commit.restype = c_int

    lib.leynet_call_begin.argtypes = [
        c_void_p,
        c_char_p,
        ptr_void_p,
        ptr_size_t,
        ptr_void_p,
        ptr_size_t,
    ]
    lib.leynet_call_begin.restype = c_int

    lib.leynet_call_commit.argtypes = [c_void_p, c_void_p, c_size_t]
    lib.leynet_call_commit.restype = c_int

    # Runtime policy, multipath, discovery, custom carrier transport & packets
    lib.leynet_network_connectivity.argtypes = [c_void_p, c_char_p, c_uint8, ptr_void_p]
    lib.leynet_network_connectivity.restype = c_int

    lib.leynet_network_peer_limits.argtypes = [c_void_p, c_char_p, c_uint8, c_uint32]
    lib.leynet_network_peer_limits.restype = c_int

    lib.leynet_network_rate_limit.argtypes = [c_void_p, c_uint32]
    lib.leynet_network_rate_limit.restype = c_int

    lib.leynet_network_set_on_demand.argtypes = [c_void_p, c_uint8]
    lib.leynet_network_set_on_demand.restype = c_int

    lib.leynet_network_path_preferences.argtypes = [
        c_void_p,
        c_uint8,
        c_uint8,
        c_uint8,
        c_uint32,
        c_uint32,
        c_uint32,
        c_uint32,
    ]
    lib.leynet_network_path_preferences.restype = c_int

    lib.leynet_network_conditions.argtypes = [
        c_void_p,
        c_uint64,
        c_uint8,
        c_uint8,
        c_uint8,
        c_uint8,
        c_uint8,
        c_uint8,
    ]
    lib.leynet_network_conditions.restype = c_int

    lib.leynet_network_interests.argtypes = [c_void_p, c_char_p]
    lib.leynet_network_interests.restype = c_int

    lib.leynet_network_discovery_generation.argtypes = [c_void_p, ptr_uint64]
    lib.leynet_network_discovery_generation.restype = c_int

    lib.leynet_network_validate_discovery.argtypes = [c_void_p, c_uint64, c_char_p]
    lib.leynet_network_validate_discovery.restype = c_int

    lib.leynet_network_announce.argtypes = [c_void_p, c_char_p, c_char_p]
    lib.leynet_network_announce.restype = c_int

    lib.leynet_network_discover.argtypes = [c_void_p, c_char_p, c_uint32, ptr_void_p]
    lib.leynet_network_discover.restype = c_int

    lib.leynet_network_pair_verified.argtypes = [c_void_p, c_char_p, c_char_p, ptr_void_p]
    lib.leynet_network_pair_verified.restype = c_int

    lib.leynet_transport_open.argtypes = [c_void_p, c_uint8, ptr_void_p]
    lib.leynet_transport_open.restype = c_int

    lib.leynet_transport_path.argtypes = [c_void_p, c_uint8, c_uint16, c_uint32, c_uint16, c_bool]
    lib.leynet_transport_path.restype = c_int

    lib.leynet_transport_ingest.argtypes = [c_void_p, c_uint8, c_void_p, c_size_t]
    lib.leynet_transport_ingest.restype = c_int

    lib.leynet_transport_egress.argtypes = [c_void_p, c_uint8, ptr_void_p, ptr_void_p, ptr_size_t]
    lib.leynet_transport_egress.restype = c_int

    lib.leynet_transport_free.argtypes = [c_void_p]
    lib.leynet_transport_free.restype = None

    lib.leynet_network_inject.argtypes = [c_void_p, c_uint8, c_void_p, c_size_t]
    lib.leynet_network_inject.restype = c_int

    lib.leynet_network_read.argtypes = [c_void_p, ptr_uint8, ptr_void_p, ptr_size_t]
    lib.leynet_network_read.restype = c_int

    lib.leynet_network_migrate.argtypes = [c_void_p, c_void_p]
    lib.leynet_network_migrate.restype = c_int

    # Lower-level packet-owning host and raw LNC1 channel ABI
    lib.leynet_host_create.argtypes = [c_void_p, c_char_p, c_char_p, ptr_void_p]
    lib.leynet_host_create.restype = c_int

    lib.leynet_host_free.argtypes = [c_void_p]
    lib.leynet_host_free.restype = None

    lib.leynet_host_snapshot_json.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_host_snapshot_json.restype = c_int

    lib.leynet_host_profiles_json.argtypes = [c_void_p, ptr_void_p]
    lib.leynet_host_profiles_json.restype = c_int

    lib.leynet_host_start.argtypes = [c_void_p, c_char_p]
    lib.leynet_host_start.restype = c_int

    lib.leynet_host_stop.argtypes = [c_void_p]
    lib.leynet_host_stop.restype = c_int

    lib.leynet_host_trust_contact.argtypes = [c_void_p, c_char_p, ptr_void_p]
    lib.leynet_host_trust_contact.restype = c_int

    lib.leynet_host_forget_peer.argtypes = [c_void_p, c_char_p, ptr_void_p]
    lib.leynet_host_forget_peer.restype = c_int

    lib.leynet_host_nearby.argtypes = [c_void_p, c_char_p, c_char_p]
    lib.leynet_host_nearby.restype = c_int

    lib.leynet_host_inject.argtypes = [c_void_p, c_uint8, c_void_p, c_size_t]
    lib.leynet_host_inject.restype = c_int

    lib.leynet_host_read_packet.argtypes = [c_void_p, ptr_uint8, ptr_void_p, ptr_size_t]
    lib.leynet_host_read_packet.restype = c_int

    lib.leynet_host_grant_scope.argtypes = [c_void_p, c_char_p, c_uint8]
    lib.leynet_host_grant_scope.restype = c_int

    lib.leynet_host_revoke_scope.argtypes = [c_void_p, c_char_p, c_uint8]
    lib.leynet_host_revoke_scope.restype = c_int

    lib.leynet_host_open_channel.argtypes = [c_void_p, c_char_p, c_uint8, ptr_void_p]
    lib.leynet_host_open_channel.restype = c_int

    lib.leynet_channel_path_revision.argtypes = [c_void_p]
    lib.leynet_channel_path_revision.restype = c_uint64

    lib.leynet_channel_send.argtypes = [c_void_p, c_void_p, c_size_t]
    lib.leynet_channel_send.restype = c_int

    lib.leynet_channel_recv.argtypes = [
        c_void_p,
        c_uint32,
        ctypes.POINTER(c_bool),
        ptr_uint64,
        ptr_void_p,
        ptr_size_t,
    ]
    lib.leynet_channel_recv.restype = c_int

    lib.leynet_channel_free.argtypes = [c_void_p]
    lib.leynet_channel_free.restype = None


def get_lib() -> ctypes.CDLL:
    """Load and return the cached `libleynet_ffi` shared library."""
    global _LIB
    if _LIB is not None:
        return _LIB

    with _LIB_LOCK:
        if _LIB is not None:
            return _LIB

        env_path = os.environ.get("LEYNET_LIB_PATH")
        if env_path:
            resolved = Path(env_path).expanduser()
            if not resolved.is_file():
                raise FileNotFoundError(
                    f"LEYNET_LIB_PATH does not point to an existing file: {resolved}"
                )
            lib = ctypes.CDLL(str(resolved))
            _configure_signatures(lib)
            _LIB = lib
            return lib

        for candidate in _candidate_library_paths():
            if candidate.is_file():
                lib = ctypes.CDLL(str(candidate))
                _configure_signatures(lib)
                _LIB = lib
                return lib

        found = ctypes_util.find_library("leynet_ffi")
        if found:
            lib = ctypes.CDLL(found)
            _configure_signatures(lib)
            _LIB = lib
            return lib

        for name in _platform_library_names():
            try:
                lib = ctypes.CDLL(name)
                _configure_signatures(lib)
                _LIB = lib
                return lib
            except OSError:
                continue

        raise OSError(
            "Unable to locate libleynet_ffi shared library. "
            "Build `cargo build -p leynet-ffi` or set LEYNET_LIB_PATH."
        )


# ---------------------------------------------------------------------------
# Marshaling & error helpers
# ---------------------------------------------------------------------------


def get_status_name(lib: ctypes.CDLL, status: Status | int) -> str:
    raw = lib.leynet_status_name(int(status))
    return raw.decode("ascii", errors="replace") if raw else "unknown"


def check_status(lib: ctypes.CDLL, status: int) -> None:
    if status == int(Status.OK):
        return
    name = get_status_name(lib, status)
    raw_detail = lib.leynet_last_error()
    detail = raw_detail.decode("utf-8", errors="replace") if raw_detail else ""
    raise LeyNetError(status, name, detail)


def encode_cstr(value: str, field_name: str = "argument") -> bytes:
    if not isinstance(value, str):
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must be a str.",
        )
    if "\x00" in value:
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must not contain NUL bytes.",
        )
    return value.encode("utf-8")


def encode_optional_cstr(value: str | os.PathLike[str] | None, field_name: str) -> bytes | None:
    if value is None:
        return None
    return encode_cstr(os.fspath(value), field_name)


def bytes_arg(data: bytes | bytearray | memoryview) -> tuple[ctypes.c_void_p, int, object]:
    """Convert a Python bytes-like object to a C pointer, length, and lifetime keeper."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            "Expected bytes, bytearray, or memoryview.",
        )
    mv = memoryview(data)
    if mv.ndim != 1 or mv.itemsize != 1:
        mv = mv.cast("B")
    length = len(mv)
    if length == 0:
        return ctypes.c_void_p(0), 0, None
    arr = (ctypes.c_uint8 * length).from_buffer_copy(mv)
    return ctypes.c_void_p(ctypes.addressof(arr)), length, arr


def take_c_string(lib: ctypes.CDLL, ptr: int | None, *, secret: bool = False) -> str:
    if not ptr:
        return ""
    try:
        return ctypes.string_at(ptr).decode("utf-8")
    finally:
        if secret:
            lib.leynet_code_free(ctypes.c_void_p(ptr))
        else:
            lib.leynet_string_free(ctypes.c_void_p(ptr))


def take_c_bytes(lib: ctypes.CDLL, ptr: int | None, length: int) -> bytes:
    try:
        if not ptr or length == 0:
            return b""
        return ctypes.string_at(ptr, length)
    finally:
        if ptr:
            lib.leynet_bytes_free(ctypes.c_void_p(ptr), length)


def validate_u8(value: int, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > 0xFF:
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must be an unsigned 8-bit integer.",
        )
    return value


def validate_u16(value: int, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > 0xFFFF:
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must be an unsigned 16-bit integer.",
        )
    return value


def validate_u32(value: int, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > 0xFFFFFFFF:
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must be an unsigned 32-bit integer.",
        )
    return value


def validate_u64(value: int, field_name: str) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        or value > 0xFFFFFFFFFFFFFFFF
    ):
        raise LeyNetError(
            Status.INVALID_ARGUMENT,
            "invalid_argument",
            f"{field_name} must be an unsigned 64-bit integer.",
        )
    return value


class NativeHandle:
    """Thread-safe, double-free-proof owner for an opaque C handle.

    Allows concurrent blocking calls while guaranteeing that `free_fn` only runs
    once after all in-flight operations on this handle have completed.
    """

    def __init__(
        self,
        ptr: int,
        free_fn: Callable[[ctypes.c_void_p], None],
        *,
        cancel_fn: Callable[[ctypes.c_void_p], object] | None = None,
    ) -> None:
        if not ptr:
            raise LeyNetError(Status.INTERNAL, "internal", "Native library returned a null handle.")
        self._cond = threading.Condition()
        self._ptr: int | None = ptr
        self._free_fn = free_fn
        self._cancel_fn = cancel_fn
        self._in_use = 0
        self._closing = False
        self._cancelled = False

    @property
    def is_closed(self) -> bool:
        with self._cond:
            return self._ptr is None or self._closing

    @contextmanager
    def borrow(self) -> Iterator[ctypes.c_void_p]:
        with self._cond:
            if self._ptr is None or self._closing:
                raise LeyNetError(Status.STATE, "state", "Handle is closed.")
            self._in_use += 1
            ptr = self._ptr
        try:
            yield ctypes.c_void_p(ptr)
        finally:
            with self._cond:
                self._in_use -= 1
                if self._in_use == 0:
                    self._cond.notify_all()

    def close(self) -> None:
        cancel_ptr: int | None = None
        cancel_fn = self._cancel_fn
        with self._cond:
            if self._ptr is None:
                return
            self._closing = True
            if self._in_use > 0 and cancel_fn is not None and not self._cancelled:
                self._cancelled = True
                self._in_use += 1
                cancel_ptr = self._ptr
        if cancel_ptr is not None and cancel_fn is not None:
            try:
                cancel_fn(ctypes.c_void_p(cancel_ptr))
            finally:
                with self._cond:
                    self._in_use -= 1
                    if self._in_use == 0:
                        self._cond.notify_all()
        with self._cond:
            while self._in_use > 0:
                self._cond.wait()
            ptr = self._ptr
            self._ptr = None
        if ptr is not None:
            self._free_fn(ctypes.c_void_p(ptr))
