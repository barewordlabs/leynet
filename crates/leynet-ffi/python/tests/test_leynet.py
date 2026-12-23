"""End-to-end unit and integration tests for LeyNet Python ctypes bindings."""

from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

from leynet import (
    Access,
    Approval,
    Call,
    Channel,
    ChannelKind,
    Delivery,
    DeploymentProfile,
    Events,
    Extensions,
    Group,
    KeyProtection,
    KeyStore,
    LeyNetError,
    Lifecycle,
    Listener,
    Network,
    Peer,
    Priority,
    RecoveryWatch,
    Service,
    Status,
    Subscriber,
    Topic,
    TransferControl,
    TransferReceipt,
    Transport,
    check_key_store,
    status_name,
    validate_contact_card,
    version,
)
from leynet._native import (
    LeyNetChannelOptions,
    LeyNetExtensions,
    LeyNetKeyStore,
    LeyNetOptions,
    LeyNetTransferOptions,
    LeyNetTransferReceipt,
)
from leynet.callbacks import _active_callback_count


def _pair_networks(
    owner: Network,
    guest: Network,
    access: Access = Access.FULL,
    *,
    use_link: bool = False,
) -> tuple[str, str]:
    """Pair two networks on loopback without logging secret codes."""
    code = owner.invite(access)
    token = Network.invitation(code) if use_link else code

    accepted: list[str] = []
    errors: list[BaseException] = []

    def accept_worker() -> None:
        try:
            accepted.append(owner.accept())
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    thread = threading.Thread(target=accept_worker, daemon=True)
    thread.start()
    owner_id = guest.pair(token)
    thread.join(timeout=20.0)
    if thread.is_alive():
        raise TimeoutError("owner.accept() did not finish in time")
    if errors:
        raise errors[0]
    return owner_id, accepted[0]


class TestLeyNetPython(unittest.TestCase):
    def test_version_status_names_and_abi_struct_sizes(self) -> None:
        self.assertEqual(version(), "leynet/v1")

        expected_names = {
            Status.OK: "ok",
            Status.INVALID_ARGUMENT: "invalid_argument",
            Status.CONFIGURATION: "configuration",
            Status.AUTHENTICATION: "authentication",
            Status.UNAVAILABLE: "unavailable",
            Status.STATE: "state",
            Status.DENIED: "denied",
            Status.CAPACITY: "capacity",
            Status.NO_ROUTE: "no_route",
            Status.PACKET: "packet",
            Status.TIMEOUT: "timeout",
            Status.EMPTY: "empty",
            Status.IO: "io",
            Status.INTERNAL: "internal",
            Status.DELIVERY_UNCERTAIN: "delivery_uncertain",
            Status.EXPIRED: "expired",
            Status.CANCELLED: "cancelled",
            Status.SUPERSEDED: "superseded",
        }
        for code, expected in expected_names.items():
            self.assertEqual(status_name(code), expected)
            self.assertEqual(Network.status_name(code), expected)
        self.assertEqual(status_name(999), "unknown")

        # Verify ctypes struct layouts match C ABI alignment on this platform.
        ptr_size = ctypes.sizeof(ctypes.c_void_p)
        if ptr_size == 8:
            self.assertEqual(ctypes.sizeof(LeyNetOptions), 80)
            self.assertEqual(ctypes.sizeof(LeyNetChannelOptions), 40)
            self.assertEqual(ctypes.sizeof(LeyNetTransferOptions), 56)
            self.assertEqual(ctypes.sizeof(LeyNetKeyStore), 48)
            self.assertEqual(ctypes.sizeof(LeyNetExtensions), 64)
        self.assertEqual(ctypes.sizeof(LeyNetTransferReceipt), 48)

    def test_invalid_config_and_redacted_errors(self) -> None:
        secret = bytes([0x11]) * 32

        with self.assertRaises(LeyNetError) as ctx:
            Network(b"too-short", "com.example.py.invalid")
        self.assertEqual(ctx.exception.status, Status.INVALID_ARGUMENT)
        self.assertEqual(ctx.exception.status_name, "invalid_argument")

        with self.assertRaises(LeyNetError) as ctx:
            Network(secret, "com.example.py.invalid", config='{"unknown_setting":true}')
        self.assertEqual(ctx.exception.status, Status.CONFIGURATION)
        self.assertEqual(ctx.exception.status_name, "configuration")
        self.assertIn("unknown_setting", ctx.exception.detail)

        with Network(secret, "com.example.py.redacted") as net:
            with self.assertRaises(LeyNetError) as pair_ctx:
                net.pair("lyn1/meet.example.com/secret98765432")
            self.assertEqual(pair_ctx.exception.status, Status.AUTHENTICATION)
            self.assertEqual(pair_ctx.exception.status_name, "authentication")
            self.assertTrue(pair_ctx.exception.detail)
            self.assertNotIn("98765432", pair_ctx.exception.detail)

    def test_wrapped_key_protection_enforcement(self) -> None:
        secret = bytes([0x22]) * 32

        # Plain software key rejected when WRAPPED protection is required.
        with self.assertRaises(LeyNetError) as ctx:
            Network(
                secret,
                "com.example.py.protection",
                wrapped=False,
                require_protection=KeyProtection.WRAPPED,
            )
        self.assertEqual(ctx.exception.status, Status.DENIED)
        self.assertEqual(ctx.exception.status_name, "denied")

        # Wrapped key accepted when WRAPPED protection is required.
        with Network(
            secret,
            "com.example.py.protection",
            profile=DeploymentProfile.DESKTOP,
            wrapped=True,
            require_protection=KeyProtection.WRAPPED,
        ) as net:
            health = net.health()
            self.assertEqual(health.get("key_protection"), "wrapped")

        # Wrapped key still rejected when HARDWARE protection is required.
        with self.assertRaises(LeyNetError) as hw_ctx:
            Network(
                secret,
                "com.example.py.protection",
                wrapped=True,
                require_protection=KeyProtection.HARDWARE,
            )
        self.assertEqual(hw_ctx.exception.status, Status.DENIED)

    def test_pairing_channels_rpc_file_transfer_and_lifecycle(self) -> None:
        owner_secret = os.urandom(32)
        guest_secret = os.urandom(32)
        namespace = "com.example.py.e2e"

        with Network(owner_secret, namespace) as owner, Network(guest_secret, namespace) as guest:
            # Verify owner() before pairing.
            self.assertIsNone(owner.owner())
            self.assertIsNone(guest.owner())

            # Verify contact_card, snapshot, diagnostics, pressure.
            card = owner.contact_card()
            self.assertTrue(card.startswith("lyn1-"))
            snap_before = owner.snapshot()
            self.assertIn("id", snap_before)
            diag = owner.diagnostics()
            self.assertIn("channel_limit", diag)
            pressure = owner.pressure()
            self.assertIn("active_channels", pressure)

            # Invite, format deep link, SVG, and Unicode QR, then pair via deep link.
            code = owner.invite(Access.FULL)
            link = Network.invitation(code)
            svg = Network.invitation(code, svg=True)
            qr = Network.qr_unicode(code)
            self.assertTrue(link.startswith("leynet://"))
            self.assertIn("<svg", svg)
            self.assertTrue(len(qr.splitlines()) >= 4)

            accepted: list[str] = []
            errors: list[BaseException] = []

            def accept_worker() -> None:
                try:
                    accepted.append(owner.accept())
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            accept_thread = threading.Thread(target=accept_worker, daemon=True)
            accept_thread.start()
            owner_id = guest.pair(link)
            accept_thread.join(timeout=20.0)
            self.assertFalse(accept_thread.is_alive())
            self.assertEqual(errors, [])
            guest_id = accepted[0]

            self.assertIsNone(owner.owner())
            guest_owner = guest.owner()
            self.assertIsInstance(guest_owner, Peer)
            assert guest_owner is not None
            self.assertEqual(guest_owner.id, owner_id)
            self.assertEqual(owner.snapshot()["id"], owner_id)
            self.assertEqual(guest.snapshot()["id"], guest_id)

            # Update member label and confirm health reflects paired peer.
            owner.set_member(guest_id, "Python Guest", Access.FULL)
            health = owner.health()
            self.assertGreaterEqual(health["devices"], 1)

            # 1) Listener + channel send / queue / flush / receive including 64 KiB payload.
            large_payload = os.urandom(64 * 1024)
            queued_1 = b"queued-frame-one"
            queued_2 = b"queued-frame-two"
            server_received: list[tuple[int, bytes]] = []
            server_peer_ids: list[str] = []
            chan_errors: list[BaseException] = []

            with owner.listen("chat", allow=[guest_id]) as listener:
                self.assertIsInstance(listener, Listener)

                def listener_worker() -> None:
                    try:
                        with listener.accept(wait=True, timeout_ms=20000) as server_ch:
                            server_peer_ids.append(server_ch.peer_id)
                            for _ in range(3):
                                server_received.append(server_ch.receive(timeout_ms=20000))
                            server_ch.send(large_payload[::-1], stream=2, timeout_ms=20000)
                    except BaseException as exc:  # pragma: no cover
                        chan_errors.append(exc)

                t = threading.Thread(target=listener_worker, daemon=True)
                t.start()

                with guest.peer(owner_id).channel(
                    "chat",
                    delivery=Delivery.ORDERED,
                    priority=Priority.INTERACTIVE,
                    timeout_ms=20000,
                ) as client_ch:
                    self.assertIsInstance(client_ch, Channel)
                    self.assertEqual(client_ch.peer_id, owner_id)
                    client_ch.send(large_payload, stream=1, timeout_ms=20000)
                    client_ch.queue(queued_1, stream=3)
                    client_ch.queue(queued_2, stream=4)
                    client_ch.flush(timeout_ms=20000)
                    reply_stream, reply_data = client_ch.receive(timeout_ms=20000)
                    stats = client_ch.stats()
                    self.assertGreaterEqual(stats["sent"], 3)
                    self.assertGreaterEqual(stats["received"], 1)

                t.join(timeout=20.0)
                self.assertFalse(t.is_alive())
                self.assertEqual(chan_errors, [])
                self.assertEqual(server_peer_ids, [guest_id])
                self.assertEqual(server_received[0], (1, large_payload))
                self.assertEqual(server_received[1], (3, queued_1))
                self.assertEqual(server_received[2], (4, queued_2))
                self.assertEqual(reply_stream, 2)
                self.assertEqual(reply_data, large_payload[::-1])

            # 1b) Independent ordered stream + service-scoped channel.
            stream_errors: list[BaseException] = []
            stream_got: list[bytes] = []

            def owner_stream_worker() -> None:
                try:
                    with owner.peer(guest_id).stream("indep", 7, timeout_ms=20000) as ch:
                        _, data = ch.receive(timeout_ms=20000)
                        stream_got.append(data)
                        ch.send(b"stream-ack", timeout_ms=20000)
                except BaseException as exc:  # pragma: no cover
                    stream_errors.append(exc)

            st_thread = threading.Thread(target=owner_stream_worker, daemon=True)
            st_thread.start()
            with guest.peer(owner_id).stream("indep", 7, timeout_ms=20000) as g_stream:
                g_stream.send(b"stream-hello", timeout_ms=20000)
                _, ack = g_stream.receive(timeout_ms=20000)
            st_thread.join(timeout=20.0)
            self.assertFalse(st_thread.is_alive())
            self.assertEqual(stream_errors, [])
            self.assertEqual(stream_got, [b"stream-hello"])
            self.assertEqual(ack, b"stream-ack")

            svc_ch_errors: list[BaseException] = []
            svc_ch_got: list[bytes] = []

            def owner_svc_ch_worker() -> None:
                try:
                    with owner.peer(guest_id).service("svc-pipe", passive=True, timeout_ms=20000) as ch:
                        _, data = ch.receive(timeout_ms=20000)
                        svc_ch_got.append(data)
                        ch.send(b"svc-ack", timeout_ms=20000)
                except BaseException as exc:  # pragma: no cover
                    svc_ch_errors.append(exc)

            sc_thread = threading.Thread(target=owner_svc_ch_worker, daemon=True)
            sc_thread.start()
            with guest.peer(owner_id).service("svc-pipe", timeout_ms=20000) as g_svc_ch:
                g_svc_ch.send(b"svc-hello", timeout_ms=20000)
                _, svc_ack = g_svc_ch.receive(timeout_ms=20000)
            sc_thread.join(timeout=20.0)
            self.assertFalse(sc_thread.is_alive())
            self.assertEqual(svc_ch_errors, [])
            self.assertEqual(svc_ch_got, [b"svc-hello"])
            self.assertEqual(svc_ack, b"svc-ack")

            # 2) Streaming RPC: serve / rpc / call / accept / caller / reply / finish.
            rpc_errors: list[BaseException] = []
            observed_callers: list[str] = []

            with owner.serve("echo", allow=[guest_id]) as server_svc:
                self.assertIsInstance(server_svc, Service)

                def rpc_worker() -> None:
                    try:
                        with server_svc.accept(timeout_ms=20000) as incoming:
                            self.assertIsInstance(incoming, Call)
                            observed_callers.append(incoming.caller())
                            req = incoming.next()
                            assert req is not None
                            incoming.reply(b"part1:" + req)
                            incoming.reply(b"part2:" + req[::-1])
                            incoming.finish()
                    except BaseException as exc:  # pragma: no cover
                        rpc_errors.append(exc)

                rpc_thread = threading.Thread(target=rpc_worker, daemon=True)
                rpc_thread.start()

                with guest.peer(owner_id).rpc("echo", timeout_ms=20000) as client_svc:
                    with client_svc.call(b"hello-rpc", timeout_ms=20000) as call:
                        chunks = list(call)
                        self.assertIsNone(call.next())

                rpc_thread.join(timeout=20.0)
                self.assertFalse(rpc_thread.is_alive())
                self.assertEqual(rpc_errors, [])
                self.assertEqual(observed_callers, [guest_id])
                self.assertEqual(chunks, [b"part1:hello-rpc", b"part2:cpr-olleh"])

            # 3) Verified file transfer: send_file / receive_file + SHA-256 verification.
            with tempfile.TemporaryDirectory() as tmp:
                src_path = Path(tmp) / "source.bin"
                dst_dir = Path(tmp) / "recv"
                dst_dir.mkdir()
                dst_path = dst_dir / "dest.bin"

                file_bytes = os.urandom(192 * 1024)
                expected_sha = hashlib.sha256(file_bytes).digest()
                src_path.write_bytes(file_bytes)

                send_receipts: list[TransferReceipt] = []
                xfer_errors: list[BaseException] = []

                def send_worker() -> None:
                    try:
                        send_receipts.append(owner.peer(guest_id).send_file("archive", src_path))
                    except BaseException as exc:  # pragma: no cover
                        xfer_errors.append(exc)

                xfer_thread = threading.Thread(target=send_worker, daemon=True)
                xfer_thread.start()
                recv_receipt = guest.peer(owner_id).receive_file(
                    "archive",
                    dst_path,
                    limit=len(file_bytes) + 1024,
                )
                xfer_thread.join(timeout=20.0)
                self.assertFalse(xfer_thread.is_alive())
                self.assertEqual(xfer_errors, [])

                send_receipt = send_receipts[0]
                self.assertEqual(send_receipt.bytes, len(file_bytes))
                self.assertEqual(recv_receipt.bytes, len(file_bytes))
                self.assertEqual(send_receipt.sha256, expected_sha)
                self.assertEqual(recv_receipt.sha256, expected_sha)
                self.assertEqual(recv_receipt.sha256_hex, expected_sha.hex())
                self.assertEqual(dst_path.read_bytes(), file_bytes)

            # 4) Membership revoke + forget (and verify non-owner forget is denied).
            with self.assertRaises(LeyNetError) as denied_forget:
                guest.forget(owner_id)
            self.assertEqual(denied_forget.exception.status, Status.DENIED)

            owner.revoke(guest_id)
            self.assertEqual(
                [p["id"] for p in owner.snapshot()["peers"] if p["id"] == guest_id],
                [],
            )

            with Network(os.urandom(32), namespace) as guest2:
                _, guest2_id = _pair_networks(owner, guest2, Access.SERVICES)
                owner.forget(guest2_id)
                self.assertEqual(
                    [p["id"] for p in owner.snapshot()["peers"] if p["id"] == guest2_id],
                    [],
                )
                guest2.shutdown()

            # 5) Events + lifecycle + idempotent shutdown + close.
            with owner.events() as ev:
                self.assertIsInstance(ev, Events)
                owner.lifecycle(Lifecycle.SUSPEND)
                owner.lifecycle(Lifecycle.RESUME)
                owner.lifecycle(Lifecycle.REBIND)
                owner.shutdown()
                owner.shutdown()  # Idempotent

                seen_events: list[str] = []
                for _ in range(16):
                    try:
                        event = ev.next(timeout_ms=2000)
                    except LeyNetError as exc:
                        if exc.status in (Status.STATE, Status.TIMEOUT):
                            break
                        raise
                    kind = str(event.get("event", ""))
                    seen_events.append(kind)
                    if kind == "shutdown":
                        break

                self.assertIn("suspended", seen_events)
                self.assertIn("resumed", seen_events)
                self.assertIn("shutdown", seen_events)

                # After shutdown event, next() must return Status.STATE.
                with self.assertRaises(LeyNetError) as post_shutdown:
                    ev.next(timeout_ms=200)
                self.assertEqual(post_shutdown.exception.status, Status.STATE)

            guest.shutdown()
            guest.close()
            guest.close()  # Idempotent close must never double-free

            # Using a closed handle raises Status.STATE.
            with self.assertRaises(LeyNetError) as closed_ctx:
                guest.snapshot()
            self.assertEqual(closed_ctx.exception.status, Status.STATE)

    def test_full_ffi_parity_groups_topics_review_recovery_reducers_and_policy(self) -> None:
        namespace = "com.example.py.parity"
        with tempfile.TemporaryDirectory() as tmp:
            owner_dir = Path(tmp) / "owner"
            guest_dir = Path(tmp) / "guest"
            topic_dir = Path(tmp) / "topic"
            reducer_dir = Path(tmp) / "reducer"
            owner_dir.mkdir(mode=0o700)
            guest_dir.mkdir(mode=0o700)
            topic_dir.mkdir(mode=0o700)
            reducer_dir.mkdir(mode=0o700)

            with (
                Network(os.urandom(32), namespace, directory=owner_dir) as owner,
                Network(os.urandom(32), namespace, directory=guest_dir) as guest,
            ):
                owner_card = owner.contact_card()
                self.assertTrue(validate_contact_card(owner_card))
                self.assertFalse(validate_contact_card("not-a-card"))

                # Enrollment review() + confirm()
                code = owner.invite(Access.FULL)
                reviewed: list[str] = []
                review_errors: list[BaseException] = []

                def review_worker() -> None:
                    try:
                        with owner.review() as approval:
                            self.assertIsInstance(approval, Approval)
                            self.assertTrue(validate_contact_card(approval.card))
                            self.assertEqual(approval.access, int(Access.FULL))
                            reviewed.append(approval.confirm())
                    except BaseException as exc:  # pragma: no cover
                        review_errors.append(exc)

                t = threading.Thread(target=review_worker, daemon=True)
                t.start()
                owner_id = guest.pair(code)
                t.join(timeout=20.0)
                self.assertFalse(t.is_alive())
                self.assertEqual(review_errors, [])
                guest_id = reviewed[0]

                # Runtime policy, connectivity, resources, inventory, recovery watch, transport
                owner.set_rate_limit(2_000_000)
                owner.set_rate_limit(0)
                owner.set_on_demand(False)
                owner.set_path_preferences(allowed=7, metered=0, low_power=False, history=128)
                owner.set_peer_limits(guest_id, channel_kinds=255, bytes_per_second=0)
                conn = owner.connectivity(guest_id, kind=0)
                self.assertIn("online", conn)
                self.assertIn("state", conn)
                self.assertIsInstance(owner.resources(), list)
                self.assertTrue(len(owner.resources()) >= 1)
                self.assertIsInstance(owner.inventory(), dict)
                self.assertIsInstance(owner.unresolved(), list)
                self.assertIsInstance(owner.pending(), list)
                self.assertIsInstance(owner.resume_safe(timeout_ms=1000), list)
                owner.set_archive_limit(16)
                gen = owner.discovery_generation()
                self.assertGreaterEqual(gen, 0)

                with owner.recovery_watch() as watch:
                    self.assertIsInstance(watch, RecoveryWatch)
                    watch.cancel()
                    with self.assertRaises(LeyNetError) as cancelled:
                        watch.wait(timeout_ms=500)
                    self.assertEqual(cancelled.exception.status, Status.CANCELLED)

                with owner.open_transport(1) as tr:
                    self.assertIsInstance(tr, Transport)
                    tr.set_path(0, mtu=1400, rtt_ms=15, loss_per_mille=0, metered=False)
                    self.assertIsNone(tr.egress(0))

                # Group multicast
                group_got: list[bytes] = []
                group_err: list[BaseException] = []
                with guest.listen("alerts", allow=[owner_id]) as glist:
                    def recv_group() -> None:
                        try:
                            with glist.accept(wait=True, timeout_ms=20000) as ch:
                                _, payload = ch.receive(timeout_ms=20000)
                                group_got.append(payload)
                        except BaseException as exc:  # pragma: no cover
                            group_err.append(exc)

                    gt = threading.Thread(target=recv_group, daemon=True)
                    gt.start()
                    with owner.group("alerts", [guest_id]) as grp:
                        self.assertIsInstance(grp, Group)
                        receipt = grp.send(b"group-broadcast")
                        self.assertEqual(receipt["recipients"][guest_id], "acknowledged")
                    gt.join(timeout=20.0)
                    self.assertEqual(group_err, [])
                    self.assertEqual(group_got, [b"group-broadcast"])

                # Durable Topic + Subscriber
                with owner.start_topic("events", [guest_id], epoch=1, directory=topic_dir) as topic:
                    self.assertIsInstance(topic, Topic)
                    with guest.subscribe(owner_id, "events", epoch=1) as sub:
                        self.assertIsInstance(sub, Subscriber)
                        pos = sub.publish("py-writer", b"durable-msg")
                        self.assertGreaterEqual(pos, 1)
                        entry = sub.next()
                        assert entry is not None
                        self.assertEqual(entry.position, pos)
                        self.assertEqual(entry.data, b"durable-msg")
                        sub.acknowledge(pos)
                        self.assertIsNone(sub.next())
                    lag = topic.lag()
                    self.assertEqual(lag["epoch"], 1)
                    self.assertGreaterEqual(lag["position"], 1)

                # Durable reducer (Service.submit + Call.begin + Call.commit)
                reducer_err: list[BaseException] = []
                with owner.serve("kv", allow=[guest_id]) as r_srv:
                    def reducer_worker() -> None:
                        try:
                            with r_srv.accept(timeout_ms=20000) as incoming:
                                step = incoming.begin(str(reducer_dir))
                                assert step is not None
                                prev_state, cmd = step
                                incoming.commit(prev_state + cmd)
                        except BaseException as exc:  # pragma: no cover
                            reducer_err.append(exc)

                    rt = threading.Thread(target=reducer_worker, daemon=True)
                    rt.start()
                    with guest.peer(owner_id).rpc("kv", timeout_ms=20000) as r_cli:
                        rec = r_cli.submit("py-reducer", b"delta-1", timeout_ms=20000)
                        self.assertEqual(rec["sequence"], 1)
                    rt.join(timeout=20.0)
                    self.assertEqual(reducer_err, [])

                # TransferControl handle + progress on live transfer
                src = Path(tmp) / "ctrl_src.bin"
                dst_dir = Path(tmp) / "ctrl_recv"
                dst_dir.mkdir()
                dst = dst_dir / "ctrl_dst.bin"
                payload = os.urandom(64 * 1024)
                src.write_bytes(payload)
                ctrl_err: list[BaseException] = []
                with TransferControl() as ctrl:
                    def send_ctrl() -> None:
                        try:
                            owner.peer(guest_id).send_file("ctrl-xfer", src, control=ctrl)
                        except BaseException as exc:  # pragma: no cover
                            ctrl_err.append(exc)

                    ct = threading.Thread(target=send_ctrl, daemon=True)
                    ct.start()
                    r = guest.peer(owner_id).receive_file("ctrl-xfer", dst, len(payload) + 1024)
                    ct.join(timeout=20.0)
                    self.assertEqual(ctrl_err, [])
                    self.assertEqual(r.bytes, len(payload))
                    prog = ctrl.progress()
                    self.assertEqual(prog["bytes"], len(payload))

                # Revoke + revoked() + allow_reenrollment()
                owner.revoke(guest_id)
                self.assertIn(guest_id, owner.revoked())
                owner.allow_reenrollment(guest_id)
                self.assertNotIn(guest_id, owner.revoked())

                owner.shutdown()
                guest.shutdown()

    def test_custom_key_store_and_extensions_callbacks(self) -> None:
        # Pure-Python RFC 7748 X25519 scalar multiplication (zero external deps).
        p = (1 << 255) - 19
        a24 = 121665

        def cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
            dummy = (-swap) & (x_2 ^ x_3)
            return x_2 ^ dummy, x_3 ^ dummy

        def x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
            k_arr = bytearray(scalar_bytes)
            k_arr[0] &= 248
            k_arr[31] &= 127
            k_arr[31] |= 64
            k = int.from_bytes(k_arr, "little")

            u_arr = bytearray(u_bytes)
            u_arr[31] &= 127
            u = int.from_bytes(u_arr, "little") % p

            x_1 = u
            x_2, z_2 = 1, 0
            x_3, z_3 = u, 1
            swap = 0
            for t in range(254, -1, -1):
                k_t = (k >> t) & 1
                swap ^= k_t
                x_2, x_3 = cswap(swap, x_2, x_3)
                z_2, z_3 = cswap(swap, z_2, z_3)
                swap = k_t

                a = (x_2 + z_2) % p
                aa = (a * a) % p
                b = (x_2 - z_2) % p
                bb = (b * b) % p
                e = (aa - bb) % p
                c = (x_3 + z_3) % p
                d = (x_3 - z_3) % p
                da = (d * a) % p
                cb = (c * b) % p
                x_3 = pow(da + cb, 2, p)
                z_3 = (x_1 * pow(da - cb, 2, p)) % p
                x_2 = (aa * bb) % p
                z_2 = (e * (aa + a24 * e)) % p

            x_2, x_3 = cswap(swap, x_2, x_3)
            z_2, z_3 = cswap(swap, z_2, z_3)
            res = (x_2 * pow(z_2, p - 2, p)) % p
            return res.to_bytes(32, "little")

        basepoint = (9).to_bytes(32, "little")
        master_seed = os.urandom(32)

        def derive_scalar(salt16: bytes | None) -> bytes:
            tag = b"root" if salt16 is None else b"salt:" + salt16
            return hashlib.sha256(master_seed + tag).digest()

        def ks_public(salt16: bytes | None) -> bytes:
            return x25519(derive_scalar(salt16), basepoint)

        def ks_agree(salt16: bytes | None, public32: bytes, peer32: bytes) -> bytes:
            scalar = derive_scalar(salt16)
            expected_pub = x25519(scalar, basepoint)
            if public32 != expected_pub:
                raise ValueError("public key mismatch")
            return x25519(scalar, peer32)

        delegated_ks = KeyStore(ks_public, ks_agree, hardware=False)
        hardware_ks = KeyStore(ks_public, ks_agree, hardware=True)

        # 1) Self-check root + 2 profile salts via leynet_key_store_check.
        salts = [os.urandom(16), os.urandom(16)]
        delegated_ks.check(salts=salts)
        check_key_store(hardware_ks, salts=salts)

        # Invalid salt length fails cleanly.
        with self.assertRaises(LeyNetError) as bad_salt:
            delegated_ks.check(salts=[b"short"])
        self.assertEqual(bad_salt.exception.status, Status.INVALID_ARGUMENT)

        # Delegated key store rejected when HARDWARE is required.
        with self.assertRaises(LeyNetError) as denied_hw:
            Network.with_key_store(
                delegated_ks,
                "com.example.py.callbacks",
                require_protection=KeyProtection.HARDWARE,
            )
        self.assertEqual(denied_hw.exception.status, Status.DENIED)

        # 2) Custom Extensions: in-memory storage, directory persistence, and allow policy.
        store_lock = threading.Lock()
        profile_blob: list[bytes | None] = [None]
        dir_blob: list[bytes | None] = [None]
        allow_calls: list[tuple[str, str, ChannelKind | int]] = []
        commit_count = [0]

        def load_profile() -> bytes | None:
            with store_lock:
                return profile_blob[0]

        def commit_profile(data: bytes) -> bool:
            with store_lock:
                profile_blob[0] = bytes(data)
                commit_count[0] += 1
                return True

        def load_dir() -> bytes | None:
            with store_lock:
                return dir_blob[0]

        def commit_dir(data: bytes) -> bool:
            with store_lock:
                dir_blob[0] = bytes(data)
                return True

        def allow_channel(peer: str, name: str, kind: ChannelKind | int) -> bool:
            with store_lock:
                allow_calls.append((peer, name, kind))
            return name != "blocked"

        ext = Extensions(
            load=load_profile,
            commit=commit_profile,
            allow=allow_channel,
            load_directory=load_dir,
            commit_directory=commit_dir,
        )

        # Invalid Extensions combinations fail closed.
        with self.assertRaises(LeyNetError):
            Extensions(load=load_profile)
        with self.assertRaises(LeyNetError):
            Extensions(load_directory=load_dir, commit_directory=commit_dir)

        namespace = "com.example.py.callbacks.live"
        guest_secret = os.urandom(32)
        baseline_callbacks = _active_callback_count()

        with (
            Network.with_key_store(
                hardware_ks,
                namespace,
                extensions=ext,
                require_protection=KeyProtection.HARDWARE,
            ) as owner,
            Network(guest_secret, namespace) as guest,
        ):
            self.assertEqual(owner.health().get("key_protection"), "hardware")

            owner_id, guest_id = _pair_networks(owner, guest, Access.FULL)
            self.assertEqual(owner.snapshot()["id"], owner_id)
            self.assertGreaterEqual(commit_count[0], 1)
            self.assertIsNotNone(profile_blob[0])

            # Allowed channel succeeds over real Noise KK backed by Python KeyStore!
            received: list[bytes] = []
            errors: list[BaseException] = []
            with owner.listen("allowed", allow=[guest_id]) as listener:
                def accept_fn() -> None:
                    try:
                        with listener.accept(wait=True, timeout_ms=20000) as ch:
                            _, payload = ch.receive(timeout_ms=20000)
                            received.append(payload)
                            ch.send(b"ack:" + payload, timeout_ms=20000)
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                t = threading.Thread(target=accept_fn, daemon=True)
                t.start()
                with guest.peer(owner_id).channel("allowed", timeout_ms=20000) as client_ch:
                    client_ch.send(b"hello-hardware-keystore", timeout_ms=20000)
                    _, reply = client_ch.receive(timeout_ms=20000)
                    self.assertEqual(reply, b"ack:hello-hardware-keystore")
                t.join(timeout=20.0)
                self.assertEqual(errors, [])
                self.assertEqual(received, [b"hello-hardware-keystore"])

            # Denied channel ("blocked") is refused by Extensions.allow callback.
            with self.assertRaises(LeyNetError) as blocked_ctx:
                owner.peer(guest_id).channel("blocked", timeout_ms=5000)
            self.assertEqual(blocked_ctx.exception.status, Status.DENIED)
            self.assertTrue(
                any(name == "blocked" and kind == ChannelKind.MESSAGES for _, name, kind in allow_calls),
                f"expected allow_channel call for 'blocked', got {allow_calls}",
            )

            owner.shutdown()
            guest.shutdown()

        # Verify retain/release cleaned up callback registry entries completely.
        self.assertEqual(_active_callback_count(), baseline_callbacks)


if __name__ == "__main__":
    unittest.main()
