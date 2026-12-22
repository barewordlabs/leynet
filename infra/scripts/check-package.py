"""Check the operating guide and its assets in a Linux or macOS archive."""

from pathlib import Path
import re
import tarfile
import sys


INFRA = Path(__file__).resolve().parents[1]


def check(target, archive):
    if target.endswith("-apple-darwin"):
        unit = "launchd/dev.leynet.owner.plist"
    elif "-linux-" in target:
        unit = "systemd/leynet@.service"
    else:
        raise ValueError(f"unsupported target {target}")

    assets = [
        "README.md", unit, str(Path(unit).with_name("owner.json")),
        "systemd/relay.json", "postgres/schema.sql", "postgres/access.sql",
        "monitoring/alerts.yml", "monitoring/alerts.test.yml", "monitoring/probe.py",
    ]
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        for source in assets:
            name = Path(source).name
            matches = [item for item in members if item.name == name]
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError(f"expected one regular file at archive root: {name}")
            if bundle.extractfile(matches[0]).read() != (INFRA / source).read_bytes():
                raise ValueError(f"{name} differs from {source}")

        # Check the arguments operators actually copy from the packaged guide.
        guide = bundle.extractfile("README.md").read().decode()
        paths = re.findall(r"(?:-f |python3 -I |promtool test rules )([^\s`]+)", guide)
        if sorted(paths) != ["access.sql", "alerts.test.yml", "probe.py", "schema.sql"]:
            raise ValueError(f"unexpected file paths in packaged commands: {paths}")


if __name__ == "__main__":
    check(*sys.argv[1:])
