"""Shared command and artifact checks for the physical mobile lab."""

import hashlib
import subprocess as sp


class LabError(RuntimeError):
    pass


def run(operation, command, *, timeout=30, expected=(0,), env=None):
    # Device output may include private paths, device identifiers or app logs.
    try:
        result = sp.run(command, stdin=sp.DEVNULL, capture_output=True, text=True,
                        errors="replace", timeout=timeout, env=env)
    except sp.TimeoutExpired:
        raise LabError(f"{operation} timed out after {timeout} seconds") from None
    except OSError:
        raise LabError(f"Could not start {operation}. Check the local tool installation.") from None
    if result.returncode not in expected:
        raise LabError(f"{operation} failed (exit {result.returncode})")
    return result


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()
