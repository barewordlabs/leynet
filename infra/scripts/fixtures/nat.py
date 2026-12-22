"""A home router in user space: nat.py cone|symmetric INSIDE_IP OUTSIDE_IP ALIAS MEETING_IP

Runs in a container on two Docker networks and answers for one unused address
on each. Both kinds only let in packets from an address and port that the
inside host already wrote to. `cone` keeps one public port for each inside
socket. `symmetric` picks another port for every destination, as some mobile
and office networks do, so peers cannot predict it. Inside hosts reach the
meeting point's TCP port under a private alias, because an unencrypted meeting
point may only have a private address.
"""
import fcntl
import select
import socket
import struct
import sys
import time

KIND, INSIDE, OUTSIDE, ALIAS, MEETING = sys.argv[1], *map(socket.inet_aton, sys.argv[2:6])
MTU = 1500


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Port:
    """One network card and the address this router answers for on it."""

    def __init__(self, name, address):
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.socket.bind((name, 0))
        self.mac = self.socket.getsockname()[4]
        self.address, self.known, self.waiting = address, {}, {}

    def arp(self, op, mac, address):
        target = mac or b"\xff" * 6
        self.socket.send(target + self.mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, op)
                         + self.mac + self.address + (mac or bytes(6)) + address)

    def receive(self):
        frame, info = self.socket.recvfrom(65600)
        if info[2] == socket.PACKET_OUTGOING:
            return None
        kind, data = frame[12:14], frame[14:]
        if kind == b"\x08\x06" and len(data) >= 28:
            op, mac, address = data[7], data[8:14], data[14:18]
            self.known[address] = mac
            for packet in self.waiting.pop(address, []):
                self.send(address, packet)
            if op == 1 and data[24:28] == self.address:
                self.arp(2, mac, address)
        return data if kind == b"\x08\x00" and frame[:6] == self.mac else None

    def send(self, to, packet):
        if to in self.known:
            self.socket.send(self.known[to] + self.mac + b"\x08\x00" + packet)
        elif len(self.waiting.setdefault(to, [])) < 32:
            self.waiting[to].append(packet)
            self.arp(1, None, to)


def rewrite(packet, source, sport, target, dport):
    """New addresses and ports, as packets that fit the network."""
    length = (packet[0] & 15) * 4
    protocol, body = packet[9], packet[length:struct.unpack_from("!H", packet, 2)[0]]
    head = 8 if protocol == 17 else (body[12] >> 4) * 4
    payload, step = body[head:], MTU - 20 - head
    # Virtual cards hand over TCP segments larger than the network carries.
    for at in range(0, max(len(payload), 1), step if protocol == 6 else MTU * 50):
        part = payload[at:at + step] if protocol == 6 else payload
        segment = bytearray(struct.pack("!HH", sport, dport) + body[4:head] + part)
        if protocol == 6:
            struct.pack_into("!I", segment, 4, (struct.unpack_from("!I", body, 4)[0] + at) & 0xFFFFFFFF)
            if at + len(part) < len(payload):
                segment[13] &= ~9  # FIN and PSH belong to the last part
        offset = 6 if protocol == 17 else 16
        segment[offset:offset + 2] = b"\0\0"
        pseudo = source + target + struct.pack("!BBH", 0, protocol, len(segment))
        struct.pack_into("!H", segment, offset, checksum(pseudo + segment) or 0xFFFF)
        header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0x4000, 63, protocol, 0,
                                       source, target))
        struct.pack_into("!H", header, 10, checksum(header))
        yield bytes(header + segment)


def main():
    cards = [name for _, name in socket.if_nameindex() if name != "lo"]
    inside = outside = None
    for name in cards:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        own = fcntl.ioctl(probe, 0x8915, struct.pack("256s", name.encode()))[20:24]
        if own[:3] == INSIDE[:3]:
            inside = Port(name, INSIDE)
        elif own[:3] == OUTSIDE[:3]:
            outside = Port(name, OUTSIDE)
    if not (inside and outside):
        sys.exit("expected one card on each network")
    by_flow, by_port, following = {}, {}, 40000
    print("ready", flush=True)
    while True:
        for ready in select.select([inside.socket, outside.socket], [], [])[0]:
            port = inside if ready is inside.socket else outside
            packet = port.receive()
            if packet is None or packet[9] not in (6, 17):
                continue
            length = (packet[0] & 15) * 4
            source, target = packet[12:16], packet[16:20]
            sport, dport = struct.unpack_from("!HH", packet, length)
            if port is inside:
                target = MEETING if target == ALIAS else target
                if target[:3] == INSIDE[:3]:
                    continue
                if target[:3] != OUTSIDE[:3]:
                    continue  # another private network is unreachable
                flow = (packet[9], source, sport) + ((target, dport) if KIND == "symmetric" else ())
                if flow not in by_flow:
                    following += 1 + 7 * (KIND == "symmetric")
                    by_flow[flow] = following
                    by_port[packet[9], following] = (source, sport, {})
                public = by_flow[flow]
                by_port[packet[9], public][2][target, dport] = time.monotonic()
                for part in rewrite(packet, OUTSIDE, public, target, dport):
                    outside.send(target, part)
            elif target == OUTSIDE:
                entry = by_port.get((packet[9], dport))
                if not entry or time.monotonic() - entry[2].get((source, sport), -1e9) > 60:
                    continue
                source = ALIAS if (packet[9], source) == (6, MEETING) else source
                for part in rewrite(packet, source, sport, entry[0], entry[1]):
                    inside.send(entry[0], part)


main()
