#!/usr/bin/env python3
"""Check how package-node.py joins platform parts. Needs no native build."""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("package_node", HERE / "package-node.py")
package_node = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package_node)


def part(platform, *, index=b"export {};\n", private=True):
    manifest = {"name": package_node.PACKAGE, "version": "0.1.0"}
    if private:
        manifest["private"] = True
    return {
        "package/package.json": (json.dumps(manifest).encode(), False),
        "package/dist/index.js": (index, False),
        f"package/build/{platform}/leynet_node.node": (platform.encode(), True),
    }


class Merge(unittest.TestCase):
    def parts(self):
        return [part(platform) for platform in sorted(package_node.RELEASED)]

    def refuses(self, parts, reason):
        with self.assertRaisesRegex(SystemExit, reason):
            package_node.merge_parts(parts)

    def test_holds_every_platform_and_can_be_published(self):
        files = package_node.merge_parts(self.parts())
        for platform in package_node.RELEASED:
            name = f"package/build/{platform}/leynet_node.node"
            self.assertEqual(files[name], (platform.encode(), True))
        self.assertNotIn("private", json.loads(files["package/package.json"][0]))
        self.assertEqual(files, package_node.merge_parts(self.parts()[::-1]))

    def test_archive_round_trip_and_digest(self):
        files = package_node.merge_parts(self.parts())
        with tempfile.TemporaryDirectory(prefix="leynet-merge-") as folder:
            path = package_node.write_archive(Path(folder), "all.tar.gz", files)
            self.assertEqual(package_node.read_archive(path), files)
            self.assertTrue((Path(folder) / "all.tar.gz.sha256").is_file())
            with self.assertRaises(FileExistsError):
                package_node.write_archive(Path(folder), "all.tar.gz", files)

    def test_refuses_incomplete_or_repeated_platforms(self):
        self.refuses(self.parts()[1:], "need parts for")
        self.refuses(self.parts() + [part("linux-x64")], "two parts for linux-x64")
        self.refuses(self.parts() + [part("win32-x64")], "need parts for")
        self.refuses([], "need parts for")

    def test_refuses_parts_that_differ(self):
        parts = self.parts()
        parts[1] = part(sorted(package_node.RELEASED)[1], index=b"other\n")
        self.refuses(parts, "disagree about package/dist/index.js")

    def test_refuses_a_part_that_npm_would_publish(self):
        parts = [part(p, private=False) for p in sorted(package_node.RELEASED)]
        self.refuses(parts, "not marked private")


if __name__ == "__main__":
    unittest.main()
