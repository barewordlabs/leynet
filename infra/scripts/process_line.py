"""Bound one line of a private, interactive subprocess protocol."""
from concurrent.futures import Future
from threading import Thread


def exchange(proc, request=None, *, timeout=60, limit=65536):
    """The caller owns the child, redirects stderr and reaps it on all exits."""
    result = Future()

    def transfer():
        try:
            if request is not None:
                proc.stdin.write(request + "\n")
                proc.stdin.flush()
            line = proc.stdout.readline(limit + 1)
            if len(line) > limit or not line.endswith("\n") or not line.strip():
                raise ValueError
        except (OSError, ValueError):
            result.set_exception(RuntimeError("worker did not provide a complete bounded response"))
        else:
            result.set_result(line)

    # Windows anonymous pipes cannot be polled with select(). Include the
    # write in the deadline as an interop message can exceed pipe capacity.
    worker = Thread(target=transfer, daemon=True)
    worker.start()
    try:
        return result.result(timeout=timeout)
    except TimeoutError:
        proc.kill()
        proc.wait(timeout=5)
        worker.join(timeout=5)
        raise TimeoutError("private worker exchange timed out") from None
