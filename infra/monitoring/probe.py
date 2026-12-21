#!/usr/bin/env python3
"""Test two independent WSS connections to one LeyNet /v1/meet switch without enrolling a device."""
import argparse
import base64
import contextlib
import hashlib
import json
import re
import secrets
import socket
import ssl
import struct
import time


class ProtocolError(Exception):
    """Unexpected WebSocket or LeyNet switch response."""


def send(s, msg, opcode=0x82):
    mask = secrets.token_bytes(4)
    length = bytes([0x80 + len(msg)]) if len(msg) < 126 else struct.pack("!BH", 254, len(msg))
    s.sendall(bytes([opcode]) + length + mask + bytes(v ^ mask[i % 4] for i, v in enumerate(msg)))


def take(s, n):
    b = bytearray()
    while len(b) < n:
        chunk = s.recv(n - len(b))
        if not chunk:
            raise EOFError()
        b.extend(chunk)
    return bytes(b)


def frame(s):
    while True:
        op, n = take(s, 2)
        if n > 126 or op not in (0x89, 0x82) or (op == 0x89 and n > 125):
            raise ProtocolError()
        if n == 126:
            n = int.from_bytes(take(s, 2), "big")
            if not 126 <= n <= 1690:
                raise ProtocolError()
        payload = take(s, n)
        if op == 0x89:
            send(s, payload, 0x8a)
        else:
            return payload


def upgrade(s, path="/v1/meet", extra="", host="localhost"):
    key = base64.b64encode(secrets.token_bytes(16))
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key.decode()}\r\n"
               f"{extra}\r\n").encode("ascii"))
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        if len(head) >= 4096:
            raise ProtocolError()
        head.extend(take(s, 1))
    status, *fields = bytes(head[:-4]).split(b"\r\n")
    parts = status.split()
    if len(parts) < 2 or parts[0] != b"HTTP/1.1":
        raise ProtocolError()
    if parts[1] == b"101":
        headers = {}
        for line in fields:
            name, sep, value = line.partition(b":")
            if not sep or name.lower() in headers:
                raise ProtocolError()
            headers[name.lower()] = value.strip()
        # RFC 6455 requires this exact WebSocket handshake calculation.
        digest = hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11", usedforsecurity=False)
        if (headers.get(b"sec-websocket-accept") != base64.b64encode(digest.digest())
                or headers.get(b"upgrade", b"").lower() != b"websocket"
                or headers.get(b"connection", b"").lower() != b"upgrade"
                or b"sec-websocket-extensions" in headers or b"sec-websocket-protocol" in headers):
            raise ProtocolError()
    return parts[1]


def remaining_timeout(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    return left


def probe(args, report, deadline):
    app_domain = hashlib.sha256(args.app_namespace.encode("utf-8")).digest()[:8]
    label = secrets.token_bytes(32)
    context = ssl.create_default_context(cafile=args.ca_file)
    context.set_alpn_protocols(["http/1.1"])
    started = time.monotonic()
    with contextlib.ExitStack() as stack:
        legs = []
        for side in (0, 1):
            report["stage"] = "connect"
            tcp = stack.enter_context(
                socket.create_connection((args.hostname, args.port), timeout=min(5.0, remaining_timeout(deadline)))
            )
            tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            tcp.settimeout(remaining_timeout(deadline))
            report["stage"] = "tls"
            ws = stack.enter_context(context.wrap_socket(tcp, server_hostname=args.hostname))
            ws.settimeout(remaining_timeout(deadline))
            expires = ssl.cert_time_to_seconds(ws.getpeercert()["notAfter"])
            left = int(expires - time.time())
            report["certificate_seconds"] = min(report.get("certificate_seconds", left), left)
            report["stage"] = "upgrade"
            host = args.hostname if args.port == 443 else f"{args.hostname}:{args.port}"
            if upgrade(ws, host=host) != b"101":
                raise ProtocolError()
            report["stage"] = "register"
            # 48-byte LNR1 registration frame: magic(4) || version(1) || kind(1) || role(1) || purpose(1) || app_domain(8) || room(32)
            send(ws, b"LNR1" + bytes([1, 0, side, 0]) + app_domain + label)
            ws.settimeout(remaining_timeout(deadline))
            if frame(ws) != b"\x01":
                raise ProtocolError()
            legs.append(ws)
        report["stage"] = "match"
        for s in legs:
            s.settimeout(remaining_timeout(deadline))
            if frame(s) != b"\x02":
                raise ProtocolError()
        matched = time.monotonic()
        report["match_ms"] = round((matched - started) * 1000, 2)
        report["stage"] = "forward"
        for i in (0, 1):
            packet = b"LNM1" + secrets.token_bytes(32) + b"\x02" + secrets.token_bytes(1653)
            legs[i].settimeout(remaining_timeout(deadline))
            send(legs[i], packet)
            legs[1 - i].settimeout(remaining_timeout(deadline))
            if frame(legs[1 - i]) != packet:
                raise ProtocolError()
        report["duplex_ms"] = round((time.monotonic() - matched) * 1000, 2)
        report["stage"] = "certificate_lifetime"
        if report["certificate_seconds"] < args.min_valid_days * 86400:
            return
        report.update(stage="complete", ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname", help="Relay DNS name or IPv4 address without a scheme or port")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--ca-file", help="Optional PEM roots for a private deployment")
    parser.add_argument("--min-valid-days", type=int, default=14)
    parser.add_argument("--app-namespace", default="leynet/v1/probe",
                        help="Application namespace hashed into the 8-byte LNR1 app_domain")
    parser.add_argument("--timeout", type=float, default=20.0,
                        help="Overall probe deadline in seconds (cross-platform)")
    args = parser.parse_args()
    if (not 0 < args.port < 65536 or not 0 <= args.min_valid_days <= 365
            or not 1.0 <= args.timeout <= 120.0
            or len(args.hostname) > 253 or any(not re.fullmatch(r"[a-zA-Z0-9-]{1,63}", part)
                                              for part in args.hostname.split("."))):
        parser.error("Invalid hostname, port, timeout or minimum certificate lifetime")

    report = {"ok": False, "stage": "trust"}
    deadline = time.monotonic() + args.timeout
    try:
        probe(args, report, deadline)
    except (OSError, TimeoutError, ProtocolError, EOFError, ValueError) as error:
        report["error"] = type(error).__name__
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
