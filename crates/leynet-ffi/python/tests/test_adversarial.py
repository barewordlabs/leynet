"""Adversarial concurrency, fault-injection, GC teardown, and backpressure tests
for the LeyNet Python ctypes bindings.
"""

from __future__ import annotations

import gc
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from leynet import (
    Access,
    Extensions,
    KeyStore,
    LeyNetError,
    Network,
    Status,
    check_key_store,
)
from leynet.callbacks import _active_callback_count


def _pair(owner: Network, guest: Network) -> tuple[str, str]:
    code = owner.invite(Access.FULL)
    accepted: list[str] = []
    errors: list[BaseException] = []

    def accept_worker() -> None:
        try:
            accepted.append(owner.accept())
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t = threading.Thread(target=accept_worker, daemon=True)
    t.start()
    owner_id = guest.pair(code)
    t.join(timeout=20.0)
    if t.is_alive():
        raise TimeoutError("owner.accept() timed out")
    if errors:
        raise errors[0]
    return owner_id, accepted[0]


class TestLeyNetPythonAdversarial(unittest.TestCase):
    def test_concurrency_saturation_many_blocked_waiters_do_not_starve_fast_ops(self) -> None:
        """Eight concurrent blocking waits (accept, receive, events, serve) must
        never starve health(), snapshot(), send(), or cancel_invite()."""
        ns = "com.example.py.adv.concurrency"
        with Network(os.urandom(32), ns) as owner, Network(os.urandom(32), ns) as guest:
            owner_id, guest_id = _pair(owner, guest)

            # Open two channels so we can park receive waiters + send on a 3rd.
            channels: dict[str, object] = {}
            errs: list[BaseException] = []

            def open_pair(name: str) -> tuple[object, object]:
                out_a: list[object] = []

                def open_owner() -> None:
                    try:
                        out_a.append(owner.peer(guest_id).channel(name, timeout_ms=20000))
                    except BaseException as exc:  # pragma: no cover
                        errs.append(exc)

                t = threading.Thread(target=open_owner, daemon=True)
                t.start()
                ch_b = guest.peer(owner_id).channel(name, timeout_ms=20000)
                t.join(timeout=20.0)
                self.assertEqual(errs, [])
                return out_a[0], ch_b

            ch1_o, ch1_g = open_pair("wait-1")
            ch2_o, ch2_g = open_pair("wait-2")
            ch3_o, ch3_g = open_pair("fast-3")

            with (
                ch1_o,
                ch1_g,
                ch2_o,
                ch2_g,
                ch3_o,
                ch3_g,
                owner.events() as ev1,
                guest.events() as ev2,
                owner.listen("idle-lst-1") as lst1,
                owner.listen("idle-lst-2") as lst2,
                owner.serve("idle-rpc-1") as srv1,
                owner.serve("idle-rpc-2") as srv2,
            ):
                waiters: list[threading.Thread] = []

                def park(fn) -> None:
                    def runner() -> None:
                        try:
                            fn()
                        except LeyNetError:
                            pass

                    t = threading.Thread(target=runner, daemon=True)
                    t.start()
                    waiters.append(t)

                # Park 8 simultaneous blocking calls across events, listeners, receives, and RPC accept.
                park(lambda: ev1.next(timeout_ms=20000))
                park(lambda: ev2.next(timeout_ms=20000))
                park(lambda: lst1.accept(wait=True, timeout_ms=20000))
                park(lambda: lst2.accept(wait=True, timeout_ms=20000))
                park(lambda: ch1_o.receive(timeout_ms=20000))
                park(lambda: ch2_o.receive(timeout_ms=20000))
                park(lambda: srv1.accept(timeout_ms=20000))
                park(lambda: srv2.accept(timeout_ms=20000))

                time.sleep(0.15)

                # While all 8 waiters are blocked, fast calls must remain sub-second!
                t0 = time.monotonic()
                h = owner.health()
                self.assertIsInstance(h, dict)
                snap = owner.snapshot()
                self.assertEqual(snap["id"], owner_id)
                code = owner.invite(Access.SERVICES)
                self.assertTrue(len(code) > 0)
                owner.cancel_invite()
                payload = b"fast-under-saturation" * 200
                ch3_o.send(payload, timeout_ms=5000)
                _, got = ch3_g.receive(timeout_ms=5000)
                self.assertEqual(got, payload)
                elapsed = time.monotonic() - t0
                self.assertLess(
                    elapsed,
                    3.0,
                    f"fast ops starved with 8 concurrent waiters ({elapsed:.2f}s)",
                )

                # Shutdown must wake all 8 blocked threads promptly.
                t_sd = time.monotonic()
                owner.shutdown()
                guest.shutdown()
                for w in waiters:
                    w.join(timeout=10.0)
                    self.assertFalse(w.is_alive(), "blocked waiter hung past shutdown")
                self.assertLess(time.monotonic() - t_sd, 10.0)

    def test_callback_fault_injection_and_gc_teardown_zero_leak(self) -> None:
        """Throwing/malformed KeyStore & Extensions callbacks fail closed and
        never leak callback registries — including GC teardown without close()."""
        before = _active_callback_count()

        # 1) Throwing KeyStore fails cleanly without leaking callback bridge.
        def boom_pub(_salt):
            raise RuntimeError("injected keystore failure")

        def boom_agree(_salt, _pub, _peer):
            raise RuntimeError("injected agree failure")

        with self.assertRaises(LeyNetError):
            check_key_store(KeyStore(public_key=boom_pub, agree=boom_agree, hardware=False))
        self.assertEqual(_active_callback_count(), before)

        # 2) KeyStore returning wrong length or all-zero public key fails closed.
        with self.assertRaises(LeyNetError):
            check_key_store(
                KeyStore(
                    public_key=lambda _s: b"short",
                    agree=lambda _s, _p, _r: b"\x00" * 32,
                    hardware=False,
                )
            )
        with self.assertRaises(LeyNetError):
            check_key_store(
                KeyStore(
                    public_key=lambda _s: b"\x00" * 32,
                    agree=lambda _s, _p, _r: b"\x01" * 32,
                    hardware=True,
                )
            )
        self.assertEqual(_active_callback_count(), before)

        # 3) Extensions whose load() throws fails Network creation cleanly with zero leak.
        with self.assertRaises(LeyNetError):
            Network(
                os.urandom(32),
                "com.example.py.adv.badload",
                extensions=Extensions(
                    load=lambda: (_ for _ in ()).throw(RuntimeError("load boom")),
                    commit=lambda _d: True,
                ),
            )
        self.assertEqual(_active_callback_count(), before)

        # 4) Extensions whose commit() returns False fails invite cleanly and fences writes.
        blob: list[bytes | None] = [None]

        with Network(
            os.urandom(32),
            "com.example.py.adv.badcommit",
            extensions=Extensions(load=lambda: blob[0], commit=lambda _d: False),
        ) as net:
            with self.assertRaises(LeyNetError):
                net.invite(Access.FULL)
            self.assertIsNone(blob[0])
            # After a failed commit, LeyNet fences further state mutations fail-closed.
            with self.assertRaises(LeyNetError) as fenced:
                net.invite(Access.FULL)
            self.assertEqual(fenced.exception.status, Status.DELIVERY_UNCERTAIN)
            net.shutdown()
        self.assertEqual(_active_callback_count(), before)

        # 5) Drop a callback-backed Network without calling close(); GC must clean up cleanly.
        def open_and_drop() -> None:
            saved: list[bytes | None] = [None]
            net = Network(
                os.urandom(32),
                "com.example.py.adv.gc",
                extensions=Extensions(
                    load=lambda: saved[0],
                    commit=lambda d: (saved.__setitem__(0, bytes(d)) or True),
                ),
            )
            net.invite(Access.FULL)
            net.cancel_invite()
            self.assertIsNotNone(saved[0])
            # Deliberately return without net.close().

        open_and_drop()
        deadline = time.monotonic() + 5.0
        while _active_callback_count() > before and time.monotonic() < deadline:
            gc.collect()
            time.sleep(0.05)
        self.assertEqual(_active_callback_count(), before)

    def test_multiplexed_rpc_backpressure_and_large_file_transfer(self) -> None:
        """Exercise 16 concurrent multi-chunk streaming RPC calls + 2 MiB file transfer."""
        ns = "com.example.py.adv.bulk"
        with (
            tempfile.TemporaryDirectory() as tmp,
            Network(os.urandom(32), ns) as owner,
            Network(os.urandom(32), ns) as guest,
        ):
            owner_id, guest_id = _pair(owner, guest)

            # 1) 16 concurrent streaming RPC calls each returning 18 chunks of 16 KiB (> WINDOW=16).
            stop_srv = threading.Event()
            srv_errors: list[BaseException] = []

            with owner.serve("py-bulk", allow=[guest_id]) as srv:
                def handle_one(call) -> None:
                    try:
                        with call:
                            req = call.next()
                            assert req is not None
                            seed = req[0]
                            chunk = bytes([(i * 13 + seed) & 0xFF for i in range(16 * 1024)])
                            for seq in range(18):
                                call.reply(bytes([seq]) + chunk, finish=(seq == 17))
                    except BaseException as exc:  # pragma: no cover
                        srv_errors.append(exc)

                def accept_loop() -> None:
                    while not stop_srv.is_set():
                        try:
                            call = srv.accept(timeout_ms=500)
                        except LeyNetError as exc:
                            if exc.status in (Status.TIMEOUT, Status.STATE, Status.CANCELLED):
                                continue
                            break
                        threading.Thread(target=handle_one, args=(call,), daemon=True).start()

                srv_thread = threading.Thread(target=accept_loop, daemon=True)
                srv_thread.start()

                with guest.peer(owner_id).rpc("py-bulk", timeout_ms=20000) as cli:
                    client_errs: list[BaseException] = []

                    def invoke(idx: int) -> None:
                        try:
                            expected = bytes([(i * 13 + idx) & 0xFF for i in range(16 * 1024)])
                            with cli.call(bytes([idx]), timeout_ms=30000) as c:
                                seq = 0
                                while True:
                                    part = c.next()
                                    if part is None:
                                        break
                                    if part[0] != seq or part[1:] != expected:
                                        raise AssertionError(f"corrupt chunk on call {idx} seq {seq}")
                                    seq += 1
                                if seq != 18:
                                    raise AssertionError(f"expected 18 chunks on call {idx}, got {seq}")
                        except BaseException as exc:  # pragma: no cover
                            client_errs.append(exc)

                    threads = [
                        threading.Thread(target=invoke, args=(i,), daemon=True) for i in range(16)
                    ]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=30.0)
                        self.assertFalse(t.is_alive())
                    self.assertEqual(client_errs, [])

                stop_srv.set()
                srv_thread.join(timeout=5.0)
                self.assertEqual(srv_errors, [])

            # 2) 2 MiB verified file transfer.
            src = Path(tmp) / "bulk2m.bin"
            dst = Path(tmp) / "bulk2m.out"
            data = os.urandom(2 * 1024 * 1024)
            expected_sha = hashlib.sha256(data).hexdigest()
            src.write_bytes(data)

            send_errs: list[BaseException] = []

            def send_worker() -> None:
                try:
                    owner.peer(guest_id).send_file("py-2m", src)
                except BaseException as exc:  # pragma: no cover
                    send_errs.append(exc)

            st = threading.Thread(target=send_worker, daemon=True)
            st.start()
            receipt = guest.peer(owner_id).receive_file("py-2m", dst, len(data) + 1024)
            st.join(timeout=30.0)
            self.assertEqual(send_errs, [])
            self.assertEqual(receipt.bytes, len(data))
            self.assertEqual(receipt.sha256_hex, expected_sha)
            self.assertEqual(hashlib.sha256(dst.read_bytes()).hexdigest(), expected_sha)

            owner.shutdown()
            guest.shutdown()

    def test_peers_can_be_collected_in_a_set(self) -> None:
        with Network(os.urandom(32), "com.example.py.adv.peers") as net:
            peers = {net.peer("0123456789abcdef"), net.peer("0123456789abcdef")}
            self.assertEqual(peers, {net.peer("0123456789abcdef")})

    def test_close_unblocks_concurrent_waiters(self) -> None:
        """close() from another thread cancels & unwinds blocked accept() and recovery_watch.wait()."""
        with Network(os.urandom(32), "com.example.py.adv.close_unblock") as close_net:
            close_net.invite(Access.SERVICES)
            watch = close_net.recovery_watch()
            wait_errs: list[BaseException] = []
            accept_errs: list[BaseException] = []

            def block_watch() -> None:
                try:
                    watch.wait(timeout_ms=60000)
                except BaseException as exc:
                    wait_errs.append(exc)

            def block_accept() -> None:
                try:
                    close_net.accept()
                except BaseException as exc:
                    accept_errs.append(exc)

            tw = threading.Thread(target=block_watch, daemon=True)
            ta = threading.Thread(target=block_accept, daemon=True)
            tw.start()
            ta.start()
            time.sleep(0.1)

            t_close = time.monotonic()
            watch.close()
            close_net.close()
            tw.join(timeout=5.0)
            ta.join(timeout=5.0)
            self.assertFalse(tw.is_alive(), "watch.close() deadlocked blocked wait()")
            self.assertFalse(ta.is_alive(), "network.close() deadlocked blocked accept()")
            self.assertLess(time.monotonic() - t_close, 5.0)
            self.assertEqual(len(wait_errs), 1)
            self.assertEqual(len(accept_errs), 1)


if __name__ == "__main__":
    unittest.main()
