"""LeyNet status codes and exception types."""

from __future__ import annotations

from enum import IntEnum


class Status(IntEnum):
    """Canonical ABI status codes matching `LeyNetStatus` in `leynet.h`."""

    OK = 0
    INVALID_ARGUMENT = 1
    CONFIGURATION = 2
    AUTHENTICATION = 3
    UNAVAILABLE = 4
    STATE = 5
    DENIED = 6
    CAPACITY = 7
    NO_ROUTE = 8
    PACKET = 9
    TIMEOUT = 10
    EMPTY = 11
    IO = 12
    INTERNAL = 13
    DELIVERY_UNCERTAIN = 14
    EXPIRED = 15
    CANCELLED = 16
    SUPERSEDED = 17


class LeyNetError(Exception):
    """Error raised when a LeyNet C ABI call returns a non-OK status.

    Attributes:
        status: Canonical :class:`Status` code (or raw ``int`` if unknown).
        status_name: Stable ASCII status name from ``leynet_status_name``.
        detail: Redacted diagnostic message from ``leynet_last_error``.
            Never contains keys, invitation codes, or private payloads.
    """

    def __init__(self, status: Status | int, status_name: str, detail: str = "") -> None:
        try:
            self.status: Status | int = Status(int(status))
        except ValueError:
            self.status = int(status)
        self.status_name = status_name
        self.detail = detail
        if detail:
            message = f"LeyNet error [{status_name} ({int(status)})]: {detail}"
        else:
            message = f"LeyNet error [{status_name} ({int(status)})]"
        super().__init__(message)
