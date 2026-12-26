"""Application-layer LeyNet network and peer handles."""

from __future__ import annotations

import atexit
import ctypes
from enum import IntEnum
import json
import os
import time
from typing import Any, Sequence
import weakref

from ._native import (
    LeyNetChannelOptions,
    LeyNetOptions,
    LeyNetTransferOptions,
    LeyNetTransferReceipt,
    NativeHandle,
    bytes_arg,
    check_status,
    encode_cstr,
    encode_optional_cstr,
    get_lib,
    get_status_name,
    take_c_bytes,
    take_c_string,
    validate_u8,
    validate_u32,
    validate_u64,
)
from .advanced import (
    Approval,
    Group,
    RecoveryWatch,
    Subscriber,
    Topic,
    TransferControl,
    Transport,
    encode_peer_ids,
)
from .callbacks import (
    Extensions,
    KeyStore,
    NetworkIo,
    _active_callback_count,
    _release_token,
)
from .channels import Channel, Delivery, Events, Listener, Priority, Service, TransferReceipt
from .errors import LeyNetError, Status


class Access(IntEnum):
    """Member permission levels matching `leynet.h`."""

    FULL = 0
    SERVICES = 1
    PACKETS = 2


class DeploymentProfile(IntEnum):
    """Resource budget profiles matching `leynet.h`."""

    DESKTOP = 0
    CONSTRAINED = 1
    MOBILE = 2
    SERVER = 3


class KeyProtection(IntEnum):
    """Key storage protection levels matching `leynet.h`."""

    SOFTWARE = 0
    WRAPPED = 1
    DELEGATED = 2
    HARDWARE = 3


class Lifecycle(IntEnum):
    """Network lifecycle operations matching `leynet.h`."""

    SUSPEND = 0
    RESUME = 1
    REBIND = 2


def version() -> str:
    """Return the LeyNet protocol identifier (e.g. ``'leynet/v1'``)."""
    lib = get_lib()
    raw = lib.leynet_version()
    return raw.decode("utf-8") if raw else ""


def status_name(status: Status | int) -> str:
    """Return the stable ASCII name for a :class:`Status` code."""
    return get_status_name(get_lib(), status)


def validate_contact_card(card: str) -> bool:
    """Return ``True`` if `card` is a valid canonical `lyn1-...` contact card."""
    lib = get_lib()
    card_b = encode_cstr(card, "card")
    return lib.leynet_contact_validate(card_b) == int(Status.OK)


class Peer:
    """Peer reference bound to a :class:`Network`."""

    def __init__(self, network: Network, peer_id: str) -> None:
        self.network = network
        self.id = peer_id

    def __repr__(self) -> str:
        return f"Peer(id={self.id!r})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Peer):
            return NotImplemented
        return self.network is other.network and self.id == other.id

    def __hash__(self) -> int:
        return hash((id(self.network), self.id))

    def channel(
        self,
        name: str,
        *,
        delivery: Delivery = Delivery.ORDERED,
        priority: Priority = Priority.NORMAL,
        ttl_ms: int = 0,
        passive: bool = False,
        timeout_ms: int = 30000,
    ) -> Channel:
        """Open a message channel to this peer."""
        return self.network._open_channel(
            peer_id=self.id,
            name=name,
            delivery=delivery,
            priority=priority,
            ttl_ms=ttl_ms,
            passive=passive,
            timeout_ms=timeout_ms,
        )

    def stream(
        self,
        name: str,
        stream: int,
        *,
        timeout_ms: int = 30000,
    ) -> Channel:
        """Open an independent ordered stream to this peer (`stream` must be nonzero)."""
        stream_u32 = validate_u32(stream, "stream")
        if stream_u32 == 0:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Independent stream number must be nonzero.",
            )
        return self.network._open_channel(
            peer_id=self.id,
            name=name,
            stream=stream_u32,
            timeout_ms=timeout_ms,
        )

    def service(
        self,
        name: str,
        *,
        passive: bool = False,
        timeout_ms: int = 30000,
    ) -> Channel:
        """Open an ordered service channel (allowed for peers limited to services)."""
        return self.network._open_channel(
            peer_id=self.id,
            name=name,
            service=True,
            passive=passive,
            timeout_ms=timeout_ms,
        )

    def rpc(
        self,
        name: str,
        *,
        listen: bool = False,
        timeout_ms: int = 30000,
    ) -> Service:
        """Open a peer-scoped streaming RPC client (`listen=False`) or listener (`listen=True`)."""
        return self.network._open_rpc(
            peer_id=self.id,
            name=name,
            listen=listen,
            timeout_ms=timeout_ms,
        )

    def send_file(
        self,
        name: str,
        path: str | os.PathLike[str],
        *,
        key: str | None = None,
        attempts: int = 0,
        reconcile: bool = False,
        control: TransferControl | None = None,
    ) -> TransferReceipt:
        """Send a local file to this peer and wait for the verified receipt."""
        return self.network._run_transfer(
            peer_id=self.id,
            name=name,
            path=path,
            receive=False,
            limit=0,
            key=key,
            attempts=attempts,
            reconcile=reconcile,
            control=control,
        )

    def receive_file(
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
        """Receive a verified file from this peer up to `limit` bytes."""
        return self.network._run_transfer(
            peer_id=self.id,
            name=name,
            path=path,
            receive=True,
            limit=limit,
            key=key,
            attempts=attempts,
            reconcile=reconcile,
            control=control,
        )


class Network:
    """Application-layer LeyNet network handle (`LeyNetNetwork`)."""

    def __init__(
        self,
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
    ) -> None:
        self._lib = get_lib()

        if (secret32 is None) == (key_store is None):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "Supply exactly one of secret32 or key_store.",
            )
        if key_store is not None and not isinstance(key_store, KeyStore):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "key_store must be a KeyStore instance.",
            )
        if extensions is not None and not isinstance(extensions, Extensions):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "extensions must be an Extensions instance.",
            )
        if network_io is not None and not isinstance(network_io, NetworkIo):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "network_io must be a NetworkIo instance.",
            )
        if wrapped and secret32 is None:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "wrapped=True requires secret32.",
            )

        secret_buf = None
        if secret32 is not None:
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

        ns_b = encode_cstr(namespace, "namespace")
        dir_b = encode_optional_cstr(directory, "directory")
        meet_b = encode_optional_cstr(meeting, "meeting")
        if isinstance(config, dict):
            cfg_b: bytes | None = encode_cstr(json.dumps(config), "config")
        else:
            cfg_b = encode_optional_cstr(config, "config")

        ks_table = None
        ks_token = 0
        ext_table = None
        ext_token = 0
        io_table = None
        io_token = 0
        try:
            opts = LeyNetOptions()
            opts.size = ctypes.sizeof(LeyNetOptions)
            if secret_buf is not None:
                opts.secret32 = ctypes.c_void_p(ctypes.addressof(secret_buf))
                opts.keys = None
            else:
                assert key_store is not None
                ks_table, ks_token = key_store._to_c_table()
                opts.secret32 = None
                opts.keys = ctypes.c_void_p(ctypes.addressof(ks_table))

            opts.app_namespace = ns_b
            opts.directory = dir_b
            opts.meeting = meet_b
            opts.config_json = cfg_b

            if extensions is not None:
                ext_table, ext_token = extensions._to_c_table()
                opts.extensions = ctypes.c_void_p(ctypes.addressof(ext_table))
            else:
                opts.extensions = None

            if network_io is not None:
                io_table, io_token = network_io._to_c_table()
                opts.network_io = ctypes.c_void_p(ctypes.addressof(io_table))
            else:
                opts.network_io = None
            opts.profile = int(profile)
            opts.wrapped = bool(wrapped)
            opts.require_protection = int(require_protection)

            out = ctypes.c_void_p()
            status = self._lib.leynet_network_create(ctypes.byref(opts), ctypes.byref(out))
            check_status(self._lib, status)
            self._handle = NativeHandle(
                int(out.value),
                self._lib.leynet_network_free,
                cancel_fn=self._lib.leynet_network_shutdown,
            )
            if ks_token or ext_token or io_token:
                _calling_python.add(self)
        finally:
            if secret_buf is not None:
                ctypes.memset(ctypes.addressof(secret_buf), 0, 32)
            if ks_token:
                _release_token(ks_token)
            if ext_token:
                _release_token(ext_token)
            if io_token:
                _release_token(io_token)

    @classmethod
    def with_key_store(
        cls,
        key_store: KeyStore,
        namespace: str,
        *,
        extensions: Extensions | None = None,
        network_io: NetworkIo | None = None,
        directory: str | os.PathLike[str] | None = None,
        meeting: str | None = None,
        config: str | dict[str, Any] | None = None,
        profile: DeploymentProfile = DeploymentProfile.DESKTOP,
        require_protection: KeyProtection = KeyProtection.DELEGATED,
    ) -> Network:
        """Create a :class:`Network` backed by a delegated or hardware :class:`KeyStore`."""
        return cls(
            None,
            namespace,
            key_store=key_store,
            extensions=extensions,
            network_io=network_io,
            directory=directory,
            meeting=meeting,
            config=config,
            profile=profile,
            wrapped=False,
            require_protection=require_protection,
        )

    def migrate(self, network_io: NetworkIo) -> None:
        """Replace the managed network generation after an interface change."""
        if not isinstance(network_io, NetworkIo):
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "network_io must be a NetworkIo instance.",
            )
        io_table, io_token = network_io._to_c_table()
        _calling_python.add(self)
        try:
            with self._handle.borrow() as ptr:
                status = self._lib.leynet_network_migrate(ptr, ctypes.byref(io_table))
                check_status(self._lib, status)
        finally:
            _release_token(io_token)

    def __enter__(self) -> Network:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __del__(self) -> None:
        handle = getattr(self, "_handle", None)
        if handle is not None:
            handle.close()

    @staticmethod
    def status_name(status: Status | int) -> str:
        """Return the stable ASCII name for a :class:`Status` code."""
        return status_name(status)

    @staticmethod
    def invitation(code: str, *, svg: bool = False) -> str:
        """Format an invitation code as a deep link (`svg=False`) or QR SVG (`svg=True`).

        Treat the returned string as secret and never log it.
        """
        lib = get_lib()
        code_b = encode_cstr(code, "code")
        fmt = 2 if svg else 1
        out = ctypes.c_void_p()
        status = lib.leynet_code_format(code_b, fmt, ctypes.byref(out))
        check_status(lib, status)
        return take_c_string(lib, out.value, secret=True)

    @staticmethod
    def qr_unicode(code: str) -> str:
        """Format an invitation code as a compact terminal Unicode QR code.

        Treat the returned string as secret and never log it.
        """
        lib = get_lib()
        code_b = encode_cstr(code, "code")
        out = ctypes.c_void_p()
        status = lib.leynet_code_format(code_b, 3, ctypes.byref(out))
        check_status(lib, status)
        return take_c_string(lib, out.value, secret=True)

    def invite(self, access: Access = Access.SERVICES) -> str:
        """Create a one-time invitation code. Treat as secret and never log it."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_invite(ptr, int(access), ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value, secret=True)

    def cancel_invite(self) -> None:
        """Cancel a pending invitation or in-flight :meth:`accept`."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_cancel_invite(ptr)
            check_status(self._lib, status)

    def accept(self) -> str:
        """Block until the invited device completes pairing and return its peer ID."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_accept(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def pair(self, code: str) -> str:
        """Join an inviter's network using a code or `leynet://` deep link."""
        code_b = encode_cstr(code, "code")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_pair(ptr, code_b, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def owner(self) -> Peer | None:
        """Return the owning :class:`Peer`, or ``None`` if this device owns or has not joined."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_owner(ptr, ctypes.byref(out))
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            return Peer(self, take_c_string(self._lib, out.value))

    def peer(self, peer_id: str) -> Peer:
        """Create a :class:`Peer` helper bound to this network."""
        encode_cstr(peer_id, "peer_id")
        return Peer(self, peer_id)

    def snapshot(self) -> dict[str, Any]:
        """Return the current network state snapshot."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_snapshot(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def health(self) -> dict[str, Any]:
        """Return the structured network health report."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_health(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def diagnostics(self) -> dict[str, Any]:
        """Return redacted diagnostics and observation timeline."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_diagnostics(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def pressure(self) -> dict[str, Any]:
        """Return live channel, queue, job, and path pressure metrics."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_pressure(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def contact_card(self) -> str:
        """Return this device's public `lyn1-...` contact card."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_contact_card(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def set_member(self, peer_id: str, name: str, access: Access) -> None:
        """Update a paired member's display name and access policy."""
        peer_b = encode_cstr(peer_id, "peer_id")
        name_b = encode_cstr(name, "name")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_set_member(ptr, peer_b, name_b, int(access))
            check_status(self._lib, status)

    def revoke(self, peer_id: str) -> None:
        """Revoke a paired peer and block its re-enrollment."""
        peer_b = encode_cstr(peer_id, "peer_id")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_revoke(ptr, peer_b)
            check_status(self._lib, status)

    def forget(self, peer_id: str) -> None:
        """Remove a peer from this network's local roster."""
        peer_b = encode_cstr(peer_id, "peer_id")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_forget(ptr, peer_b)
            check_status(self._lib, status)

    def allow_reenrollment(self, peer_id: str) -> None:
        """Allow a previously revoked peer ID to enroll again."""
        peer_b = encode_cstr(peer_id, "peer_id")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_allow_reenrollment(ptr, peer_b)
            check_status(self._lib, status)

    def revoked(self) -> list[str]:
        """Return the list of currently revoked peer IDs."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_revoked(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def review(self) -> Approval:
        """Wait for an incoming pairing enrollment to review explicitly before approving."""
        with self._handle.borrow() as ptr:
            card_out = ctypes.c_void_p()
            access_out = ctypes.c_uint8(0)
            approval_out = ctypes.c_void_p()
            status = self._lib.leynet_network_review(
                ptr,
                ctypes.byref(card_out),
                ctypes.byref(access_out),
                ctypes.byref(approval_out),
            )
            check_status(self._lib, status)
            card = take_c_string(self._lib, card_out.value)
            return Approval(int(approval_out.value), card, int(access_out.value), self)

    def pending(self) -> list[str]:
        """Return pending enrollments awaiting confirmation or reconciliation."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_pending(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def reconcile_peer(self, peer_id: str, *, timeout_ms: int = 10000) -> None:
        """Reconcile a pending enrollment result for `peer_id`."""
        peer_b = encode_cstr(peer_id, "peer_id")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_reconcile(ptr, peer_b, timeout_u32)
            check_status(self._lib, status)

    def bind_device(self, account: str, peer_id: str, *, delegate: bool = False) -> None:
        """Associate `peer_id` with an application `account` (optionally as a voting trustee)."""
        account_b = encode_cstr(account, "account")
        peer_b = encode_cstr(peer_id, "peer_id")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_bind_device(ptr, account_b, peer_b, bool(delegate))
            check_status(self._lib, status)

    def account_peer(self, account: str) -> str:
        """Return the primary peer ID bound to `account`."""
        account_b = encode_cstr(account, "account")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_account_peer(ptr, account_b, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def devices(self, account: str) -> list[str]:
        """Return all peer IDs bound to `account`."""
        account_b = encode_cstr(account, "account")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_devices(ptr, account_b, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def vote(
        self,
        owner: str,
        card: str,
        access: Access,
        *,
        previous: str | None = None,
        timeout_ms: int = 30000,
    ) -> None:
        """Cast a trustee vote authorizing `card` with `access` on `owner`."""
        owner_b = encode_cstr(owner, "owner")
        card_b = encode_cstr(card, "card")
        prev_b = encode_optional_cstr(previous, "previous")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_vote(
                ptr, owner_b, card_b, int(access), prev_b, timeout_u32
            )
            check_status(self._lib, status)

    def retire_owner(self, successor: str) -> None:
        """Permanently retire this owner in favor of `successor`."""
        succ_b = encode_cstr(successor, "successor")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_retire_owner(ptr, succ_b)
            check_status(self._lib, status)

    def assume_ownership(self, trusted_directory: str | os.PathLike[str]) -> None:
        """Import an administrator-controlled retired owner store to assume ownership."""
        dir_b = encode_cstr(os.fspath(trusted_directory), "trusted_directory")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_assume_ownership(ptr, dir_b)
            check_status(self._lib, status)

    def follow_owner(self, previous: str, verified_card: str) -> None:
        """Follow a verified successor owner contact card replacing `previous`."""
        prev_b = encode_cstr(previous, "previous")
        card_b = encode_cstr(verified_card, "verified_card")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_follow_owner(ptr, prev_b, card_b)
            check_status(self._lib, status)

    def group(self, name: str, peer_ids: Sequence[str]) -> Group:
        """Open a fixed-membership multicast :class:`Group` over `peer_ids`."""
        peers_b = encode_peer_ids(peer_ids, "peer_ids")
        name_b = encode_cstr(name, "name")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_group_open(ptr, peers_b, name_b, ctypes.byref(out))
            check_status(self._lib, status)
            return Group(int(out.value), self)

    def start_topic(
        self,
        name: str,
        peer_ids: Sequence[str],
        *,
        epoch: int,
        directory: str | os.PathLike[str],
    ) -> Topic:
        """Host a durable ordered :class:`Topic` backed by `directory`."""
        peers_b = encode_peer_ids(peer_ids, "peer_ids")
        name_b = encode_cstr(name, "name")
        epoch_u64 = validate_u64(epoch, "epoch")
        dir_b = encode_cstr(os.fspath(directory), "directory")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_topic_start(
                ptr, peers_b, name_b, epoch_u64, dir_b, ctypes.byref(out)
            )
            check_status(self._lib, status)
            return Topic(int(out.value), self)

    def subscribe(self, owner: str, name: str, *, epoch: int) -> Subscriber:
        """Open a durable :class:`Subscriber` for topic `name` hosted by `owner` at `epoch`."""
        owner_b = encode_cstr(owner, "owner")
        name_b = encode_cstr(name, "name")
        epoch_u64 = validate_u64(epoch, "epoch")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_subscriber_open(
                ptr, owner_b, name_b, epoch_u64, ctypes.byref(out)
            )
            check_status(self._lib, status)
            return Subscriber(int(out.value), self)

    def unresolved(self) -> list[dict[str, Any]]:
        """Return unresolved durable work items."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_unresolved(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def resume_safe(self, *, timeout_ms: int = 10000) -> list[dict[str, Any]]:
        """Run one safe recovery reconciliation pass (`1..=300000` ms)."""
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_resume_safe(ptr, timeout_u32, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def inventory(self) -> dict[str, Any]:
        """Return live and archived recovery inventory, writer fences, and leases."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_inventory(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def resources(self) -> list[dict[str, Any]]:
        """Return live resource budget and current allocation entries."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_resources(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def recovery_watch(self) -> RecoveryWatch:
        """Open a :class:`RecoveryWatch` cursor for recovery readiness notifications."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_recovery_watch(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return RecoveryWatch(int(out.value), self)

    def stage_recovery(
        self,
        key: str,
        peer_ids: Sequence[str],
        name: str,
        data: bytes | bytearray | memoryview,
    ) -> None:
        """Stage a durable group payload under `key` before delivery."""
        key_b = encode_cstr(key, "key")
        peers_b = encode_peer_ids(peer_ids, "peer_ids")
        name_b = encode_cstr(name, "name")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_recovery_stage(
                ptr, key_b, peers_b, name_b, buf_ptr, length
            )
            check_status(self._lib, status)

    def deliver_recovery(self, key: str, group: Group | None = None) -> dict[str, Any]:
        """Deliver or inspect a staged recovery payload (pass `group=None` to inspect only)."""
        key_b = encode_cstr(key, "key")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            if group is not None:
                with group._handle.borrow() as grp_ptr:
                    status = self._lib.leynet_recovery_deliver(
                        ptr, key_b, grp_ptr, ctypes.byref(out)
                    )
            else:
                status = self._lib.leynet_recovery_deliver(
                    ptr, key_b, ctypes.c_void_p(0), ctypes.byref(out)
                )
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def reconcile_recovery(self, key: str, peer_id: str, *, received: bool) -> None:
        """Record an explicit out-of-band delivery confirmation for recovery `key`."""
        key_b = encode_cstr(key, "key")
        peer_b = encode_cstr(peer_id, "peer_id")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_recovery_reconcile(ptr, key_b, peer_b, 1 if received else 0)
            check_status(self._lib, status)

    def abandon_recovery(self, key: str) -> None:
        """Destructively discard local recovery work for `key`."""
        key_b = encode_cstr(key, "key")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_recovery_abandon(ptr, key_b)
            check_status(self._lib, status)

    def retire_recovery(self, key: str) -> None:
        """Retire a completed recovery entry for `key`."""
        key_b = encode_cstr(key, "key")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_recovery_retire(ptr, key_b)
            check_status(self._lib, status)

    def archive_recovery(self, key: str) -> None:
        """Move a completed recovery entry for `key` into the archive."""
        key_b = encode_cstr(key, "key")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_recovery_archive(ptr, key_b)
            check_status(self._lib, status)

    def set_archive_limit(self, limit: int) -> None:
        """Set the recovery auto-archive retention limit (`0..=128`; `0` disables auto-archive)."""
        limit_u32 = validate_u32(limit, "limit")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_archive_limit(ptr, limit_u32)
            check_status(self._lib, status)

    def connectivity(self, peer_id: str, *, kind: int = 0) -> dict[str, Any]:
        """Inspect effective path connectivity for `peer_id` and channel `kind` (`0..=7`)."""
        peer_b = encode_cstr(peer_id, "peer_id")
        kind_u8 = validate_u8(kind, "kind")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_connectivity(
                ptr, peer_b, kind_u8, ctypes.byref(out)
            )
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def set_peer_limits(
        self, peer_id: str, *, channel_kinds: int = 255, bytes_per_second: int = 0
    ) -> None:
        """Apply channel-kind bitmask and pacing cap to `peer_id` (`255`/`0` resets)."""
        peer_b = encode_cstr(peer_id, "peer_id")
        kinds_u8 = validate_u8(channel_kinds, "channel_kinds")
        bps_u32 = validate_u32(bytes_per_second, "bytes_per_second")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_peer_limits(ptr, peer_b, kinds_u8, bps_u32)
            check_status(self._lib, status)

    def set_rate_limit(self, bytes_per_second: int) -> None:
        """Apply a global outbound byte-rate cap (`0` removes the cap)."""
        bps_u32 = validate_u32(bytes_per_second, "bytes_per_second")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_rate_limit(ptr, bps_u32)
            check_status(self._lib, status)

    def set_on_demand(self, enabled: bool) -> None:
        """Enable or disable on-demand relay connection behavior."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_set_on_demand(ptr, 1 if enabled else 0)
            check_status(self._lib, status)

    def set_path_preferences(
        self,
        *,
        allowed: int = 7,
        metered: int = 0,
        low_power: bool = False,
        history: int = 256,
        primary: int = 0,
        carrier: int = 0,
        direct: int = 0,
    ) -> None:
        """Atomically update multipath selection preferences."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_path_preferences(
                ptr,
                validate_u8(allowed, "allowed"),
                validate_u8(metered, "metered"),
                1 if low_power else 0,
                validate_u32(history, "history"),
                validate_u32(primary, "primary"),
                validate_u32(carrier, "carrier"),
                validate_u32(direct, "direct"),
            )
            check_status(self._lib, status)

    def set_conditions(
        self,
        *,
        generation: int,
        metered: int = 0,
        flags: int = 0,
        background: int = 0,
        normal: int = 0,
        interactive: int = 0,
        channel_kinds: int = 255,
    ) -> None:
        """Update platform power/network conditions (`flags`: 1 battery, 2 thermal, 4 background)."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_conditions(
                ptr,
                validate_u64(generation, "generation"),
                validate_u8(metered, "metered"),
                validate_u8(flags, "flags"),
                validate_u8(background, "background"),
                validate_u8(normal, "normal"),
                validate_u8(interactive, "interactive"),
                validate_u8(channel_kinds, "channel_kinds"),
            )
            check_status(self._lib, status)

    def set_interests(self, pairs: Sequence[str] | str) -> None:
        """Declare peer-pair traffic interests (comma-separated string or sequence)."""
        joined = pairs if isinstance(pairs, str) else ",".join(pairs)
        pairs_b = encode_cstr(joined, "pairs")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_interests(ptr, pairs_b)
            check_status(self._lib, status)

    def discovery_generation(self) -> int:
        """Capture the current external discovery generation before scanning."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_uint64(0)
            status = self._lib.leynet_network_discovery_generation(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return int(out.value)

    def validate_discovery(self, generation: int, devices: str | Sequence[dict[str, Any]]) -> None:
        """Submit externally discovered nearby device records for validation."""
        gen_u64 = validate_u64(generation, "generation")
        raw = devices if isinstance(devices, str) else json.dumps(list(devices))
        raw_b = encode_cstr(raw, "devices")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_validate_discovery(ptr, gen_u64, raw_b)
            check_status(self._lib, status)

    def announce(self, name: str, destination: str) -> None:
        """Broadcast a local discovery hint for `name` to `destination` (`ip:port`)."""
        name_b = encode_cstr(name, "name")
        dest_b = encode_cstr(destination, "destination")
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_announce(ptr, name_b, dest_b)
            check_status(self._lib, status)

    def discover(self, bind_address: str, *, timeout_ms: int = 1000) -> list[dict[str, Any]]:
        """Listen on `bind_address` for local discovery hints up to `timeout_ms`."""
        bind_b = encode_cstr(bind_address, "bind_address")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_discover(ptr, bind_b, timeout_u32, ctypes.byref(out))
            check_status(self._lib, status)
            return json.loads(take_c_string(self._lib, out.value))

    def pair_verified(self, code: str, device: str | dict[str, Any]) -> str:
        """Pair using `code` while pinning an independently verified nearby device record."""
        code_b = encode_cstr(code, "code")
        dev_raw = device if isinstance(device, str) else json.dumps(device)
        dev_b = encode_cstr(dev_raw, "device")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_network_pair_verified(ptr, code_b, dev_b, ctypes.byref(out))
            check_status(self._lib, status)
            return take_c_string(self._lib, out.value)

    def open_transport(self, count: int) -> Transport:
        """Attach a pluggable custom datagram :class:`Transport` with `count` carrier paths."""
        count_u8 = validate_u8(count, "count")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_transport_open(ptr, count_u8, ctypes.byref(out))
            check_status(self._lib, status)
            return Transport(int(out.value), self)

    def inject(self, layer: int, data: bytes | bytearray | memoryview) -> None:
        """Inject a raw IP/Ethernet packet (`layer`: 0=IP, 1=Ethernet) into the mesh."""
        layer_u8 = validate_u8(layer, "layer")
        buf_ptr, length, _keep = bytes_arg(data)
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_inject(ptr, layer_u8, buf_ptr, length)
            check_status(self._lib, status)

    def read_packet(self) -> tuple[int, bytes] | None:
        """Read the next decrypted `(layer, packet)` from the mesh, or ``None`` if empty."""
        with self._handle.borrow() as ptr:
            layer_out = ctypes.c_uint8(0)
            data_out = ctypes.c_void_p()
            len_out = ctypes.c_size_t(0)
            status = self._lib.leynet_network_read(
                ptr, ctypes.byref(layer_out), ctypes.byref(data_out), ctypes.byref(len_out)
            )
            if status == int(Status.EMPTY):
                return None
            check_status(self._lib, status)
            return int(layer_out.value), take_c_bytes(self._lib, data_out.value, len_out.value)

    def _encode_allow(self, allow: Sequence[str] | None) -> bytes | None:
        if allow is None:
            return None
        ids = list(allow)
        if not ids:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "allow list must not be empty; pass None to allow all members.",
            )
        for peer_id in ids:
            encode_cstr(peer_id, "peer_id")
            if "," in peer_id:
                raise LeyNetError(
                    Status.INVALID_ARGUMENT,
                    "invalid_argument",
                    "Peer IDs must not contain commas.",
                )
        return ",".join(ids).encode("utf-8")

    def listen(self, name: str, allow: Sequence[str] | None = None) -> Listener:
        """Open a reusable listener for incoming channels named `name`."""
        name_b = encode_cstr(name, "name")
        allow_b = self._encode_allow(allow)
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_listener_open(ptr, name_b, allow_b, ctypes.byref(out))
            check_status(self._lib, status)
            return Listener(int(out.value), self)

    def serve(self, name: str, allow: Sequence[str] | None = None) -> Service:
        """Serve a streaming RPC service named `name` to allowed (or all) members."""
        name_b = encode_cstr(name, "name")
        allow_b = self._encode_allow(allow)
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_serve(ptr, name_b, allow_b, ctypes.byref(out))
            check_status(self._lib, status)
            return Service(int(out.value), self)

    def events(self) -> Events:
        """Open an independent event cursor starting from now."""
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_events_open(ptr, ctypes.byref(out))
            check_status(self._lib, status)
            return Events(int(out.value), self)

    def lifecycle(self, operation: Lifecycle) -> None:
        """Apply a lifecycle transition (`SUSPEND`, `RESUME`, or `REBIND`)."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_lifecycle(ptr, int(operation))
            check_status(self._lib, status)

    def shutdown(self) -> None:
        """Gracefully flush and stop the network without freeing the handle. Idempotent."""
        with self._handle.borrow() as ptr:
            status = self._lib.leynet_network_shutdown(ptr)
            check_status(self._lib, status)

    def close(self) -> None:
        """Idempotently shut down (if needed) and free this network handle."""
        self._handle.close()

    # ------------------------------------------------------------------
    # Internal helpers delegated by Peer
    # ------------------------------------------------------------------

    def _open_channel(
        self,
        *,
        peer_id: str,
        name: str,
        stream: int = 0,
        delivery: Delivery = Delivery.ORDERED,
        priority: Priority = Priority.NORMAL,
        ttl_ms: int = 0,
        service: bool = False,
        passive: bool = False,
        timeout_ms: int = 30000,
    ) -> Channel:
        peer_b = encode_cstr(peer_id, "peer_id")
        name_b = encode_cstr(name, "name")
        opts = LeyNetChannelOptions()
        opts.size = ctypes.sizeof(LeyNetChannelOptions)
        opts.peer = peer_b
        opts.name = name_b
        opts.stream = validate_u32(stream, "stream")
        opts.ttl_ms = validate_u32(ttl_ms, "ttl_ms")
        opts.timeout_ms = validate_u32(timeout_ms, "timeout_ms")
        opts.mode = int(delivery)
        opts.priority = int(priority)
        opts.service = bool(service)
        opts.passive = bool(passive)

        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_messages_open(ptr, ctypes.byref(opts), ctypes.byref(out))
            check_status(self._lib, status)
            return Channel(int(out.value), self)

    def _open_rpc(
        self,
        *,
        peer_id: str,
        name: str,
        listen: bool = False,
        timeout_ms: int = 30000,
    ) -> Service:
        peer_b = encode_cstr(peer_id, "peer_id")
        name_b = encode_cstr(name, "name")
        timeout_u32 = validate_u32(timeout_ms, "timeout_ms")
        with self._handle.borrow() as ptr:
            out = ctypes.c_void_p()
            status = self._lib.leynet_service_open(
                ptr,
                peer_b,
                name_b,
                bool(listen),
                timeout_u32,
                ctypes.byref(out),
            )
            check_status(self._lib, status)
            return Service(int(out.value), self)

    def _run_transfer(
        self,
        *,
        peer_id: str | None,
        name: str | None,
        path: str | os.PathLike[str],
        receive: bool,
        limit: int,
        key: str | None = None,
        attempts: int = 0,
        reconcile: bool = False,
        control: TransferControl | None = None,
    ) -> TransferReceipt:
        peer_b = encode_optional_cstr(peer_id, "peer_id")
        name_b = encode_optional_cstr(name, "name")
        path_b = encode_cstr(os.fspath(path), "path")
        key_b = encode_optional_cstr(key, "key")
        if attempts < 0 or attempts > 255:
            raise LeyNetError(
                Status.INVALID_ARGUMENT,
                "invalid_argument",
                "attempts must be between 0 and 255.",
            )

        opts = LeyNetTransferOptions()
        opts.size = ctypes.sizeof(LeyNetTransferOptions)
        opts.peer = peer_b
        opts.name = name_b
        opts.path = path_b
        opts.key = key_b
        opts.limit = validate_u64(limit, "limit")
        opts.receive = bool(receive)
        opts.attempts = int(attempts)
        opts.reconcile = bool(reconcile)

        receipt = LeyNetTransferReceipt()
        with self._handle.borrow() as ptr:
            if control is not None:
                with control._handle.borrow() as ctrl_ptr:
                    status = self._lib.leynet_transfer_run(
                        ctrl_ptr,
                        ptr,
                        ctypes.byref(opts),
                        ctypes.byref(receipt),
                    )
            else:
                status = self._lib.leynet_transfer_run(
                    ctypes.c_void_p(0),
                    ptr,
                    ctypes.byref(opts),
                    ctypes.byref(receipt),
                )
            check_status(self._lib, status)
            return TransferReceipt(
                bytes=int(receipt.bytes),
                resumed_from=int(receipt.resumed_from),
                sha256=bytes(receipt.sha256),
            )


# The networks that have callbacks in Python.
_calling_python: weakref.WeakSet[Network] = weakref.WeakSet()


def _close_before_exit() -> None:
    """Close these networks while Python can still answer them.

    Later, and up to Python 3.13, a thread that asks for the interpreter never
    gets it. LeyNet would wait for a callback, and Python for LeyNet.
    """
    networks = list(_calling_python)
    for network in networks:
        network.close()
    # Its own threads let go of the callbacks a moment later.
    end = time.monotonic() + 0.5
    while networks and _active_callback_count() and time.monotonic() < end:
        time.sleep(0.005)


atexit.register(_close_before_exit)
if hasattr(os, "register_at_fork"):
    # LeyNet does not run in a forked process, so closing would never end there.
    os.register_at_fork(after_in_child=_calling_python.clear)
