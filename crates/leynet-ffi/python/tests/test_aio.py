"""The asyncio client against the synchronous one that it wraps."""

from __future__ import annotations

import ast
import asyncio
import inspect
import os
from pathlib import Path
import tempfile
import unittest

import leynet
from leynet import aio

# These wait for something. The asyncio client is more patient by default.
WAITS = {"timeout_ms"}


class Wrappers(unittest.TestCase):
    """A wrong name or argument inside a wrapper only shows when it is called."""

    def pairs(self) -> list[tuple[type, type, ast.ClassDef]]:
        tree = ast.parse(Path(aio.__file__).read_text(encoding="utf-8"))
        nodes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
        found = [
            (getattr(leynet, node.name.removeprefix("Async")), getattr(aio, node.name), node)
            for node in nodes
            if node.name.startswith("Async")
        ]
        self.assertGreater(len(found), 11)
        return found

    def test_calls_fit_what_they_wrap(self) -> None:
        checked = 0
        for sync, _, node in self.pairs():
            for call in ast.walk(node):
                if not isinstance(call, ast.Call):
                    continue
                target, args = call.func, call.args
                if isinstance(target, ast.Name) and target.id == "_run":
                    target, args = args[0], args[1:]
                if not isinstance(target, ast.Attribute) or ast.unparse(target.value) != "self._inner":
                    continue
                with self.subTest(sync.__name__ + "." + target.attr):
                    named = {word.arg: None for word in call.keywords if word.arg}
                    inspect.signature(getattr(sync, target.attr)).bind(None, *args, **named)
                checked += 1
        self.assertGreater(checked, 60)

    def test_parameters_are_the_same(self) -> None:
        for sync, asynchronous, _ in self.pairs():
            for name, method in inspect.getmembers(asynchronous, inspect.isfunction):
                other = inspect.getattr_static(sync, name, None)
                if name.startswith("_") or not inspect.isfunction(other):
                    continue
                with self.subTest(f"{sync.__name__}.{name}"):
                    wanted, found = (
                        [
                            (p.name, p.kind, None if p.name in WAITS else p.default)
                            for p in inspect.signature(function).parameters.values()
                        ]
                        for function in (other, method)
                    )
                    self.assertEqual(found, wanted)


class Live(unittest.TestCase):
    def test_groups_topics_and_durable_commands(self) -> None:
        async def main(folder: Path) -> None:
            space = f"leynet-aio-{os.getpid()}"
            async with (
                await aio.AsyncNetwork.open(os.urandom(32), space, directory=folder / "owner") as owner,
                await aio.AsyncNetwork.open(os.urandom(32), space, directory=folder / "guest") as guest,
            ):
                code = await owner.invite(leynet.Access.FULL)
                member, host = await asyncio.gather(owner.accept(), guest.pair(code))

                async with await guest.listen("alerts", [host.id]) as listener:
                    # Opening a group waits for its members.
                    opening = owner.group("alerts", [member.id])
                    incoming, group = await asyncio.gather(listener.accept(), opening)
                    async with incoming, group:
                        receipt = await group.send(b"all")
                        self.assertEqual((await incoming.receive())[1], b"all")
                        self.assertEqual(receipt["recipients"][member.id], "acknowledged")

                topic = await owner.start_topic("events", [member.id], epoch=1, directory=folder / "topic")
                async with topic, await guest.subscribe(host.id, "events", epoch=1) as reader:
                    position = await reader.publish("journal", b"entry")
                    entry = await reader.next()
                    assert entry is not None
                    self.assertEqual((entry.position, entry.data), (position, b"entry"))
                    await reader.acknowledge(position)
                    self.assertEqual(await topic.advance([member.id]), 2)

                async with await owner.serve("kv", [member.id]) as service:

                    async def answer(times: int) -> list[bool]:
                        applied = []
                        for _ in range(times):
                            async with await service.accept() as call:
                                step = call.apply(folder / "state", lambda state, more: state + more)
                                applied.append(await step)
                        return applied

                    answering = asyncio.create_task(answer(3))
                    async with await host.rpc("kv") as client:
                        for sequence, command in enumerate((b"a", b"b"), start=1):
                            receipt = await client.submit("counter", command)
                            self.assertEqual(receipt["sequence"], sequence)
                        # The same command again changes nothing.
                        self.assertEqual((await client.commit(2, b"b"))["sequence"], 2)
                        self.assertEqual(await answering, [True, True, False])

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(asyncio.wait_for(main(Path(folder)), 120))


if __name__ == "__main__":
    unittest.main()
