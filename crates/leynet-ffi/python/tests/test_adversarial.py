"""Adversarial concurrency, fault-injection, GC teardown, and backpressure tests
for the LeyNet Python ctypes bindings.
"""

from __future__ import annotations

import gc
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Callable
import unittest

from leynet import (
    Access,
    Channel,
    Extensions,
    Group,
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


def _wait_until_away(channel: Channel) -> None:
    """Until a channel has noticed that its peer left, a message can still set out."""
    limit = time.monotonic() + 60.0
    while channel.stats()["ready"]:
        if time.monotonic() > limit:
            raise TimeoutError("the other device never went away")
        time.sleep(0.005)


# Ends with an open network for each kind of callbacks, and perhaps a thread that
# still uses one. Without a thread, Python frees them all as it ends.
OPEN_AT_EXIT = """
import atexit, os, sys, threading

def report():
    from leynet.callbacks import _active_callback_count
    print("callbacks left:", _active_callback_count(), flush=True)

# Comes after the hook of leynet, because that one is registered later.
atexit.register(report)

from leynet import Extensions, KeyStore, LeyNetError, Network, NetworkIo

sys.path.insert(0, sys.argv[1])
from test_leynet import x25519

secret = os.urandom(32)
base = (9).to_bytes(32, "little")

def storage():
    saved = []
    def commit(data):
        saved[:] = [bytes(data)]
        return True
    return Extensions(load=lambda: saved[0] if saved else None, commit=commit)

def open_network(secret=None, **callbacks):
    return Network(secret, "com.example.py.adv.exit", config={"local_discovery": False}, **callbacks)

networks = [
    open_network(os.urandom(32), extensions=storage()),
    open_network(os.urandom(32), extensions=storage()),
    open_network(key_store=KeyStore(
        lambda salt: x25519(secret, base),
        lambda salt, own, peer: x25519(secret, peer),
    )),
    open_network(os.urandom(32), network_io=NetworkIo(
        valid=lambda: True,
        resolve=lambda host, port: [],
        bind_udp=lambda address: -1,
        connect_tcp=lambda address, timeout_ms: -1,
    )),
]
networks[0].invite()
networks[1].invite()

def wait():
    try:
        networks[1].accept()
    except LeyNetError:
        pass

if sys.argv[2] == "a thread waits":
    threading.Thread(target=wait, daemon=True).start()
print("end of program", flush=True)
"""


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

    def _assert_close_ends(self, handle: Channel | Group, *calls: Callable[[], object]) -> None:
        ended: list[Status | None] = []

        def wait(call: Callable[[], object]) -> None:
            try:
                call()
                ended.append(None)
            except LeyNetError as error:
                ended.append(error.status)

        waiting = [threading.Thread(target=wait, args=(call,), daemon=True) for call in calls]
        for thread in waiting:
            thread.start()
        # A call that begins after close() gets another answer.
        limit = time.monotonic() + 30.0
        while handle._handle._in_use < len(calls) and time.monotonic() < limit:
            time.sleep(0.01)
        closing = threading.Thread(target=handle.close, daemon=True)
        closing.start()
        for thread in (closing, *waiting):
            thread.join(timeout=30.0)
            self.assertFalse(thread.is_alive(), f"{thread.name} still waits")
        self.assertEqual(ended, [Status.CANCELLED] * len(calls))

    def test_closing_a_channel_or_group_ends_the_calls_that_wait_on_it(self) -> None:
        """However long the other device is away."""
        ns = "com.example.py.adv.away"
        with Network(os.urandom(32), ns) as owner, Network(os.urandom(32), ns) as guest:
            owner_id, guest_id = _pair(owner, guest)
            far: list[Channel] = []

            def open_far() -> None:
                far.extend(guest.peer(owner_id).channel(name) for name in ("chat", "news"))

            opening = threading.Thread(target=open_far, daemon=True)
            opening.start()
            near = owner.peer(guest_id).channel("chat")
            group = owner.group("news", [guest_id])
            opening.join(timeout=30.0)
            owner.stage_recovery("later", [guest_id], "news", b"are you there?")
            guest.shutdown()
            _wait_until_away(near)

            near.queue(b"are you there?")
            self._assert_close_ends(
                near,
                lambda: near.send(b"hello?"),
                near.flush,
                lambda: near.receive(timeout_ms=600_000),
            )
            with self.assertRaises(LeyNetError):
                near.send(b"closed")
            self._assert_close_ends(
                group,
                lambda: group.send(b"hello?"),
                lambda: owner.deliver_recovery("later", group),
            )

    def test_network_io_and_migrate_lifecycle_zero_leak(self) -> None:
        from leynet import NetworkIo
        from leynet.callbacks import _active_callback_count

        with self.assertRaises(LeyNetError) as ctx:
            NetworkIo(
                valid="not-callable",  # type: ignore[arg-type]
                resolve=lambda h, p: [],
                bind_udp=lambda a: -1,
                connect_tcp=lambda a, t: -1,
            )
        self.assertEqual(ctx.exception.status, Status.INVALID_ARGUMENT)

        def make_io() -> NetworkIo:
            return NetworkIo(
                valid=lambda: True,
                resolve=lambda host, port: [],
                bind_udp=lambda local_addr: -1,
                connect_tcp=lambda remote_addr, timeout_ms: -1,
                local_ipv4=lambda: "127.0.0.1",
                local_ipv6=lambda: None,
            )

        before = _active_callback_count()
        with Network(
            os.urandom(32),
            "com.example.py.adv.netio",
            config={"local_discovery": False},
            network_io=make_io(),
        ) as net:
            net.migrate(make_io())
            net.shutdown()
        # Wait briefly for worker teardown to release NetworkIo references.
        deadline = time.monotonic() + 5.0
        while _active_callback_count() > before and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(_active_callback_count(), before)

    def test_python_exits_with_open_networks_that_have_callbacks(self) -> None:
        """Up to 3.13 such a program never ended: LeyNet and Python waited for each other."""
        for case in ("nobody waits", "a thread waits"):
            with self.subTest(case):
                program = subprocess.run(
                    [sys.executable, "-B", "-c", OPEN_AT_EXIT, str(Path(__file__).parent), case],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(program.returncode, 0, program.stderr)
                self.assertIn("end of program", program.stdout)
                self.assertIn("callbacks left: 0", program.stdout)

    def test_asyncio_pairing_channels_rpc_file_and_cancellation(self) -> None:
        """Verify first-class Python asyncio API end-to-end with async with/for and cancellation."""
        import asyncio
        from leynet import AsyncNetwork

        async def scenario() -> None:
            ns = "com.example.py.adv.asyncio"
            async with (
                await AsyncNetwork.open(os.urandom(32), ns) as owner,
                await AsyncNetwork.open(os.urandom(32), ns) as guest,
            ):
                code = await owner.invite(Access.FULL)
                guest_peer, owner_peer = await asyncio.gather(owner.accept(), guest.pair(code))
                self.assertEqual((await guest.owner()).id, owner_peer.id)  # type: ignore[union-attr]

                # Channels over asyncio.gather (`owner_peer` is on `guest`, `guest_peer` is on `owner`)
                async with (
                    await owner.listen("aio-chat", allow=[guest_peer.id]) as listener,
                ):
                    srv_ch, cli_ch = await asyncio.gather(
                        listener.accept(timeout_ms=10000),
                        owner_peer.channel("aio-chat", timeout_ms=10000),
                    )
                    async with srv_ch, cli_ch:
                        await cli_ch.send(b"hello-asyncio")
                        stream, data = await srv_ch.receive(timeout_ms=10000)
                        self.assertEqual((stream, data), (1, b"hello-asyncio"))
                        await srv_ch.queue(b"q1")
                        await srv_ch.queue(b"q2")
                        await srv_ch.flush(timeout_ms=10000)
                        self.assertEqual((await cli_ch.receive(timeout_ms=10000))[1], b"q1")
                        self.assertEqual((await cli_ch.receive(timeout_ms=10000))[1], b"q2")

                # Streaming RPC + async for + task cancellation
                # (`serve()` drives new opens while `accept()` is active.)
                async with await owner.serve("aio-rpc", allow=[guest_peer.id]) as srv:
                    first_accept = asyncio.create_task(srv.accept(timeout_ms=10000))
                    async with await owner_peer.rpc("aio-rpc", timeout_ms=10000) as cli:
                        call_cli = await cli.call(b"stream3", timeout_ms=10000)
                        call_srv = await first_accept
                        async with call_cli, call_srv:
                            self.assertEqual(await call_srv.next(), b"stream3")
                            await call_srv.reply(b"p1")
                            await call_srv.reply(b"p2")
                            await call_srv.reply(b"p3", finish=True)
                            parts = [chunk async for chunk in call_cli]
                            self.assertEqual(parts, [b"p1", b"p2", b"p3"])

                        # Verify cancelling a blocked AsyncCall.next() cancels the native call cleanly.
                        stall_cli, stall_srv = await asyncio.gather(
                            cli.call(b"cancel-me", timeout_ms=10000),
                            srv.accept(timeout_ms=10000),
                        )
                        async with stall_cli, stall_srv:
                            self.assertEqual(await stall_srv.next(), b"cancel-me")
                            waiter = asyncio.create_task(stall_cli.next())
                            await asyncio.sleep(0.05)
                            waiter.cancel()
                            with self.assertRaises(asyncio.CancelledError):
                                await waiter

                # File transfer via AsyncPeer
                with tempfile.TemporaryDirectory() as tmp:
                    src = Path(tmp) / "aio.bin"
                    dst = Path(tmp) / "aio.out"
                    payload = os.urandom(96 * 1024)
                    src.write_bytes(payload)
                    sent, recvd = await asyncio.gather(
                        guest_peer.send_file("aio-file", src),
                        owner_peer.receive_file("aio-file", dst, len(payload)),
                    )
                    self.assertEqual(sent.sha256, recvd.sha256)
                    self.assertEqual(dst.read_bytes(), payload)

                # AsyncEvents async for terminates cleanly on shutdown
                async with owner.events() as evs:
                    await owner.shutdown()
                    seen = [ev["event"] async for ev in evs]
                    self.assertIn("shutdown", seen)
                await guest.shutdown()

        asyncio.run(scenario())

    def test_asyncio_waits_lose_nothing_and_hold_up_nobody(self) -> None:
        """Cancelled waits keep their message, and many waits leave room for a send."""
        import asyncio
        import leynet.aio as aio

        async def scenario() -> None:
            ns = "com.example.py.adv.waits"
            async with (
                await aio.AsyncNetwork.open(os.urandom(32), ns) as owner,
                await aio.AsyncNetwork.open(os.urandom(32), ns) as guest,
            ):
                code = await owner.invite(Access.FULL)
                to_guest, to_owner = await asyncio.gather(owner.accept(), guest.pair(code))

                async def pair(name: str) -> tuple[aio.AsyncChannel, aio.AsyncChannel]:
                    return await asyncio.gather(to_guest.channel(name), to_owner.channel(name))

                left, right = await pair("news")
                # Every wait gives up long before its message comes.
                for i in range(5):
                    with self.assertRaises(asyncio.TimeoutError):
                        await asyncio.wait_for(right.receive(), 0.02)
                    await left.send(b"%d" % i)
                    self.assertEqual((await right.receive(timeout_ms=10000))[1], b"%d" % i)
                with self.assertRaises(LeyNetError) as nothing:
                    await right.receive(timeout_ms=0)
                self.assertEqual(nothing.exception.status, Status.TIMEOUT)
                with self.assertRaises(LeyNetError):
                    await right.receive(timeout_ms=-1)

                # Silence does not end a loop over the messages.
                quiet, aio._QUIET_MS = aio._QUIET_MS, 50
                try:
                    async def first() -> bytes:
                        async for _, data in right:
                            return data
                        raise AssertionError("the loop ended")

                    waiting = asyncio.create_task(first())
                    await asyncio.sleep(0.3)
                    await left.send(b"late")
                    self.assertEqual(await asyncio.wait_for(waiting, 10), b"late")
                finally:
                    aio._QUIET_MS = quiet

                # More waits than the default executor of asyncio has threads.
                service = await owner.serve("many", allow=[to_guest.id])
                accepts = [asyncio.create_task(service.accept()) for _ in range(48)]
                await asyncio.sleep(0.2)
                await asyncio.wait_for(left.send(b"through"), 10)
                self.assertEqual((await right.receive(timeout_ms=10000))[1], b"through")
                for task in accepts:
                    task.cancel()
                await asyncio.gather(*accepts, return_exceptions=True)

                # A cancelled wait does not hold up the end either.
                waiting = asyncio.create_task(right.receive())
                await asyncio.sleep(0.05)
                waiting.cancel()
                started = time.monotonic()
                await asyncio.gather(right.aclose(), left.aclose(), service.aclose())
                self.assertLess(time.monotonic() - started, 10)

        asyncio.run(asyncio.wait_for(scenario(), 120))

    def test_asyncio_closing_a_channel_or_group_ends_its_sends(self) -> None:
        """Also one that was cancelled, but whose thread still waits for the other device."""
        import asyncio
        import leynet.aio as aio

        async def scenario() -> None:
            ns = "com.example.py.adv.aio_away"
            async with (
                await aio.AsyncNetwork.open(os.urandom(32), ns) as owner,
                await aio.AsyncNetwork.open(os.urandom(32), ns) as guest,
            ):
                code = await owner.invite(Access.FULL)
                to_guest, to_owner = await asyncio.gather(owner.accept(), guest.pair(code))
                left, right = await asyncio.gather(to_guest.channel("chat"), to_owner.channel("chat"))
                group, member = await asyncio.gather(
                    owner.group("news", [to_guest.id]), to_owner.channel("news")
                )
                await guest.shutdown()
                _wait_until_away(left.sync)
                async with left:
                    with self.assertRaises(asyncio.TimeoutError):
                        await asyncio.wait_for(left.send(b"are you there?"), 0.2)
                    sending = asyncio.create_task(left.send(b"hello?"))
                    while left.sync._handle._in_use < 2:
                        await asyncio.sleep(0.01)
                with self.assertRaises(LeyNetError) as ended:
                    await sending
                self.assertEqual(ended.exception.status, Status.CANCELLED)

                async with group:
                    sending = asyncio.create_task(group.send(b"hello?"))
                    while group._inner._handle._in_use < 1:
                        await asyncio.sleep(0.01)
                with self.assertRaises(LeyNetError) as ended:
                    await sending
                self.assertEqual(ended.exception.status, Status.CANCELLED)
                await right.aclose()
                await member.aclose()

        asyncio.run(asyncio.wait_for(scenario(), 60))

    def test_asyncio_nobody_joins_after_accept_or_review_is_cancelled(self) -> None:
        """Giving up withdraws the invitation, and leaves nothing that takes the next device."""
        import asyncio
        import leynet.aio as aio

        async def scenario() -> None:
            ns = "com.example.py.adv.giveup"
            async with (
                await aio.AsyncNetwork.open(os.urandom(32), ns) as owner,
                await aio.AsyncNetwork.open(os.urandom(32), ns) as guest,
            ):
                for wait in (owner.accept, owner.review):
                    await owner.invite(Access.FULL)
                    with self.assertRaises(asyncio.TimeoutError):
                        await asyncio.wait_for(wait(), 0.1)
                    self.assertEqual(owner.sync._handle._in_use, 0)
                    self.assertFalse((await owner.snapshot())["inviting"])
                code = await owner.invite(Access.FULL)
                member, _ = await asyncio.gather(owner.accept(), guest.pair(code))
                self.assertEqual(member.id, (await guest.snapshot())["id"])

        asyncio.run(asyncio.wait_for(scenario(), 120))

    def test_asyncio_keeps_a_device_that_joins_while_accept_is_cancelled(self) -> None:
        import asyncio
        import leynet.aio as aio

        class TooLate:
            """A network where the device joins in the moment that nobody waits any more."""

            def __init__(self) -> None:
                self.withdrawn = threading.Event()
                self.declined = threading.Event()

            def accept(self) -> str:
                self.withdrawn.wait(60)
                return "0123456789abcdef"

            def review(self) -> SimpleNamespace:
                self.withdrawn.wait(60)
                return SimpleNamespace(_handle=SimpleNamespace(close=self.declined.set))

            def cancel_invite(self) -> None:
                self.withdrawn.set()

            def peer(self, peer_id: str) -> SimpleNamespace:
                return SimpleNamespace(id=peer_id)

        async def scenario() -> None:
            network = aio.AsyncNetwork(TooLate())  # type: ignore[arg-type]
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(network.accept(), 0.05)
            network.sync.withdrawn.clear()
            # This one would wait if the device were lost.
            joined = await asyncio.wait_for(network.accept(), 30)
            self.assertEqual(joined.id, "0123456789abcdef")

            # Nobody can decide about a request any more, so it is declined.
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(network.review(), 0.05)
            self.assertTrue(network.sync.declined.is_set())

        asyncio.run(scenario())

    def test_host_and_raw_channel_abi(self) -> None:
        """Verify lower-level Host packet ABI round-trip and fail-closed checks."""
        from leynet import Host

        secret = bytes([0x51]) * 32
        with Host(secret) as host:
            encoded = host.profiles_json()
            parsed = json.loads(encoded)
            self.assertEqual(parsed["format_version"], 1)

            with Host(secret, profiles=encoded) as reopened:
                self.assertEqual(reopened.profiles_json(), encoded)
                reopened.start({"port": 0})
                snap = reopened.snapshot()
                self.assertIn("id", snap)
                self.assertIsNone(reopened.read_packet())
                with self.assertRaises(LeyNetError) as bad_layer:
                    reopened.inject(99, b"bad")
                self.assertEqual(bad_layer.exception.status, Status.INVALID_ARGUMENT)
                reopened.stop()

        # Future profile version, malformed JSON, and embedded NUL fail closed.
        future = encoded.replace('"format_version":1', '"format_version":200')
        for bad in (future, "[]"):
            with self.assertRaises(LeyNetError) as ctx:
                Host(secret, profiles=bad)
            self.assertEqual(ctx.exception.status, Status.CONFIGURATION)

        with self.assertRaises(LeyNetError) as nul_ctx:
            Host(secret, config='{"local_discovery":false}\x00junk')
        self.assertEqual(nul_ctx.exception.status, Status.INVALID_ARGUMENT)


if __name__ == "__main__":
    unittest.main()
