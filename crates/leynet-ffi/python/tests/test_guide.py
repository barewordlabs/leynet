"""Runs the samples of the guide, `README.md`."""

from __future__ import annotations

import os
from pathlib import Path
import re
import tempfile
import textwrap
import unittest

GUIDE = Path(__file__).resolve().parents[1] / "README.md"


class Guide(unittest.TestCase):
    def test_samples(self) -> None:
        samples = re.findall(r"```python\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL)
        self.assertEqual(len(samples), 5)
        pair, service, files, health, asynchronous = samples
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder, "source"), Path(folder, "target")
            source.write_bytes(os.urandom(200_000))
            files = files.replace('"/path/to/source.bin"', "source")
            files = files.replace('"/path/to/dest.bin"', "target")
            # The guide marks the first line as another thread's.
            files = re.sub(
                r"^send_receipt = (.*)$",
                r"sending = Future()\nthreading.Thread(target=lambda: sending.set_result(\1)).start()",
                files,
                flags=re.MULTILINE,
            )
            files = files.replace("send_receipt.", "sending.result(60).")
            # These go on where the first one is, with both devices connected.
            rest = "\n".join([service, "guest_id = accepted[0]", files, health])
            names = {"source": source, "target": target}
            code = "from concurrent.futures import Future\n" + pair + textwrap.indent(rest, "    ")
            exec(compile(code, str(GUIDE), "exec"), names)
            self.assertEqual(names["received"], [(1, b"ping")])
            self.assertEqual(names["chunks"], [b"echo:hello"])
            self.assertEqual(target.read_bytes(), source.read_bytes())
            self.assertEqual(names["event"], {"event": "shutdown"})
        exec(compile(asynchronous, str(GUIDE), "exec"), {})


if __name__ == "__main__":
    unittest.main()
