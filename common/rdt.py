"""
rdt.py
Application-layer Reliable Data Transfer on UDP:
- 16-bit Internet checksum
- Selective Repeat + sliding window
- AIMD congestion control
- SYN/SYN-ACK/ACK handshake
- abort_event support for ABOR
"""
import socket
import struct
import time
import random

MAX_PAYLOAD = 1024
HEADER_FMT = "!IIBHHH"  # seq, ack, flags, window, length, checksum
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 15 bytes

FLAG_SYN = 0x01
FLAG_ACK = 0x02
FLAG_FIN = 0x04
FLAG_DATA = 0x08


def checksum16(data: bytes) -> int:
    length = len(data)
    if length % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def make_packet(seq: int, ack: int, flags: int, window: int, payload: bytes = b"") -> bytes:
    length = len(payload)
    partial = struct.pack("!IIBHH", seq, ack, flags, window, length)
    chk = checksum16(partial + payload)
    header = struct.pack(HEADER_FMT, seq, ack, flags, window, length, chk)
    return header + payload


def parse_packet(raw: bytes):
    if len(raw) < HEADER_SIZE:
        return None, False
    seq, ack, flags, window, length, chk = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
    payload = raw[HEADER_SIZE:HEADER_SIZE + length]
    partial = struct.pack("!IIBHH", seq, ack, flags, window, length)
    calculated = checksum16(partial + payload)
    valid = calculated == chk and len(payload) == length
    info = {
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "window": window,
        "length": length,
        "payload": payload,
    }
    return info, valid


class TransferAborted(Exception):
    pass


class HandshakeError(Exception):
    pass


def handshake_active(sock, peer_addr, retries=8, timeout=1.0):
    sock.settimeout(timeout)
    for _ in range(retries):
        sock.sendto(make_packet(0, 0, FLAG_SYN, 0), peer_addr)
        try:
            raw, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        info, valid = parse_packet(raw)
        if valid and (info["flags"] & FLAG_SYN) and (info["flags"] & FLAG_ACK):
            sock.sendto(make_packet(0, 0, FLAG_ACK, 0), addr)
            return addr
    raise HandshakeError("Handshake timed out (active mode)")


def handshake_passive(sock, timeout=30.0, ack_retries=8, ack_wait=1.0):
    sock.settimeout(timeout)
    while True:
        raw, addr = sock.recvfrom(2048)
        info, valid = parse_packet(raw)
        if not (valid and info["flags"] & FLAG_SYN):
            continue
        sock.settimeout(ack_wait)
        for _ in range(ack_retries):
            sock.sendto(make_packet(0, 0, FLAG_SYN | FLAG_ACK, 0), addr)
            try:
                raw2, addr2 = sock.recvfrom(2048)
            except socket.timeout:
                continue
            info2, valid2 = parse_packet(raw2)
            if valid2 and (info2["flags"] & FLAG_ACK) and addr2 == addr:
                return addr
        raise HandshakeError("Handshake timed out (passive mode)")


class SRSender:
    """Selective Repeat sender with AIMD."""

    def __init__(
        self,
        sock: socket.socket,
        dest_addr,
        max_window: int = 16,
        timeout: float = 0.4,
        loss_rate: float = 0.0,
    ):
        self.sock = sock
        self.dest_addr = dest_addr
        self.max_window = max_window
        self.timeout = timeout
        self.loss_rate = loss_rate
        self.cwnd = 4
        self.retransmit_count = 0
        self.packets_sent = 0

    def sendraw(self, pkt: bytes):
        if self.loss_rate and random.random() < self.loss_rate:
            return
        self.sock.sendto(pkt, self.dest_addr)
        self.packets_sent += 1

    def send(self, data: bytes, progress_cb=None, abort_event=None) -> int:
        chunks = [data[i:i + MAX_PAYLOAD] for i in range(0, len(data), MAX_PAYLOAD)]
        if not chunks:
            chunks = [b""]
        n = len(chunks)
        acked = [False] * n
        send_time = {}
        base = 0
        next_seq = 0
        peer_window = self.max_window
        self.sock.settimeout(0.05)

        while base < n:
            if abort_event is not None and abort_event.is_set():
                raise TransferAborted()

            effective_window = max(1, min(self.cwnd, peer_window, self.max_window))

            while next_seq < n and next_seq < base + effective_window:
                flags = FLAG_DATA
                if next_seq == n - 1:
                    flags |= FLAG_FIN
                pkt = make_packet(next_seq, 0, flags, self.max_window, chunks[next_seq])
                self.sendraw(pkt)
                send_time[next_seq] = time.time()
                next_seq += 1

            try:
                raw, _ = self.sock.recvfrom(2048)
                info, valid = parse_packet(raw)
                if valid and info["flags"] & FLAG_ACK:
                    peer_window = max(1, info["window"] or self.max_window)
                    s = info["ack"]
                    if 0 <= s < n and not acked[s]:
                        acked[s] = True
                        if progress_cb:
                            progress_cb(sum(acked), n)
                    while base < n and acked[base]:
                        base += 1
                    if base == next_seq and self.cwnd < self.max_window:
                        self.cwnd += 1
            except socket.timeout:
                pass

            now = time.time()
            timed_out = False
            for s in range(base, next_seq):
                if not acked[s] and now - send_time.get(s, 0) > self.timeout:
                    flags = FLAG_DATA
                    if s == n - 1:
                        flags |= FLAG_FIN
                    pkt = make_packet(s, 0, flags, self.max_window, chunks[s])
                    self.sendraw(pkt)
                    send_time[s] = now
                    timed_out = True
                    self.retransmit_count += 1
            if timed_out:
                self.cwnd = max(1, self.cwnd // 2)

        return n


class SRReceiver:
    """Selective Repeat receiver with out-of-order buffer."""

    def __init__(self, sock: socket.socket, max_window: int = 16, idle_timeout: float = 20.0):
        self.sock = sock
        self.max_window = max_window
        self.idle_timeout = idle_timeout

    def recv(self, progress_cb=None, abort_event=None) -> bytes:
        received = {}
        expected = 0
        last_seq = None
        result = bytearray()
        # Short poll so abort_event is checked ~every 0.2s
        poll = 0.2
        self.sock.settimeout(poll)
        idle = 0.0

        while True:
            if abort_event is not None and abort_event.is_set():
                raise TransferAborted()

            try:
                raw, addr = self.sock.recvfrom(2048)
                idle = 0.0
            except socket.timeout:
                idle += poll
                if idle >= self.idle_timeout:
                    raise TransferAborted("Data channel idle timeout -- transfer failed")
                continue

            info, valid = parse_packet(raw)
            if not valid or not (info["flags"] & FLAG_DATA):
                continue

            seq = info["seq"]
            if info["flags"] & FLAG_FIN:
                last_seq = seq

            if seq not in received:
                received[seq] = info["payload"]

            ack_pkt = make_packet(0, seq, FLAG_ACK, self.max_window)
            self.sock.sendto(ack_pkt, addr)

            while expected in received:
                result.extend(received.pop(expected))
                expected += 1
                if progress_cb:
                    if last_seq is not None:
                        progress_cb(expected, last_seq + 1)
                    else:
                        progress_cb(expected, max(expected + 4, 8))

            if last_seq is not None and expected > last_seq:
                break

        return bytes(result)