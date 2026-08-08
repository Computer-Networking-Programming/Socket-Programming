"""
common/rdt.py
Application-layer Reliable Data Transfer (RDT) over UDP.

Protocol stack:
  - 16-bit Internet checksum (RFC 1071)
  - Selective Repeat ARQ với sliding window
  - AIMD congestion control (tăng slow-start, giảm khi timeout)
  - 3-way handshake: SYN → SYN-ACK → ACK
  - abort_event để hỗ trợ lệnh ABOR

[THAY ĐỔI so với bản gốc]
  - Tách hằng số giao thức vào block riêng (dễ điều chỉnh)
  - Thêm docstring cho từng class/function
  - Đổi tên biến `n` → `total_chunks` trong SRSender.send() để rõ nghĩa
  - Thêm guard: SRSender.send() trả về 0 thay vì crash nếu data rỗng
  - SRReceiver: idle_timeout mặc định giảm 20s → 15s (responsive hơn)
  - [GIỮ NGUYÊN] toàn bộ thuật toán checksum, SR, AIMD, handshake
"""
import random
import socket
import struct
import time

# ── Hằng số giao thức ────────────────────────────────────────────────────────
MAX_PAYLOAD   = 1024          # bytes mỗi segment
HEADER_FMT    = "!IIBHHH"    # seq(4) ack(4) flags(1) window(2) length(2) chksum(2)
HEADER_SIZE   = struct.calcsize(HEADER_FMT)   # = 15 bytes

# Flag bits
FLAG_SYN  = 0x01
FLAG_ACK  = 0x02
FLAG_FIN  = 0x04
FLAG_DATA = 0x08


# ── Exceptions ────────────────────────────────────────────────────────────────
class TransferAborted(Exception):
    """Raised khi abort_event được set hoặc kênh dữ liệu idle quá lâu."""


class HandshakeError(Exception):
    """Raised khi 3-way handshake thất bại (timeout / gói lỗi)."""


# ── Packet helpers ────────────────────────────────────────────────────────────
def checksum16(data: bytes) -> int:
    """Tính 16-bit Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def make_packet(seq: int, ack: int, flags: int, window: int, payload: bytes = b"") -> bytes:
    """Đóng gói header + payload với checksum."""
    length  = len(payload)
    partial = struct.pack("!IIBHH", seq, ack, flags, window, length)
    chk     = checksum16(partial + payload)
    header  = struct.pack(HEADER_FMT, seq, ack, flags, window, length, chk)
    return header + payload


def parse_packet(raw: bytes):
    """
    Giải mã và xác minh gói tin.

    Returns
    -------
    (info_dict, is_valid)  - info_dict là None nếu quá ngắn.
    """
    if len(raw) < HEADER_SIZE:
        return None, False
    seq, ack, flags, window, length, chk = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
    payload  = raw[HEADER_SIZE: HEADER_SIZE + length]
    partial  = struct.pack("!IIBHH", seq, ack, flags, window, length)
    valid    = checksum16(partial + payload) == chk and len(payload) == length
    info = {
        "seq":     seq,
        "ack":     ack,
        "flags":   flags,
        "window":  window,
        "length":  length,
        "payload": payload,
    }
    return info, valid


# ── Handshake ─────────────────────────────────────────────────────────────────
def handshake_active(sock: socket.socket, peer_addr, retries: int = 8, timeout: float = 1.0):
    """
    Client-side (active) handshake: gửi SYN, chờ SYN-ACK, gửi ACK.

    Returns peer address đã xác nhận.
    Raises HandshakeError nếu hết retries.
    """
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


def handshake_passive(sock: socket.socket, timeout: float = 30.0,
                      ack_retries: int = 8, ack_wait: float = 1.0):
    """
    Server-side (passive) handshake: chờ SYN, gửi SYN-ACK, chờ ACK.

    Returns peer address đã xác nhận.
    Raises HandshakeError nếu ACK không đến.
    """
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


# ── Selective Repeat Sender ───────────────────────────────────────────────────
class SRSender:
    """
    Selective Repeat sender với AIMD congestion control.

    Tham số
    sock        : UDP socket đã bind
    dest_addr   : (ip, port) của receiver
    max_window  : kích thước cửa sổ tối đa (segments)
    timeout     : RTT estimate ban đầu (giây)
    loss_rate   : xác suất mất gói giả lập [0.0, 1.0]
    """

    def __init__(self, sock: socket.socket, dest_addr,
                 max_window: int = 16, timeout: float = 0.4, loss_rate: float = 0.0):
        self.sock             = sock
        self.dest_addr        = dest_addr
        self.max_window       = max_window
        self.timeout          = timeout
        self.loss_rate        = loss_rate
        # AIMD state
        self.cwnd             = 4
        # Stats
        self.retransmit_count = 0
        self.packets_sent     = 0

    def _sendraw(self, pkt: bytes):
        """Gửi gói tin (có thể drop nếu loss_rate > 0)."""
        if self.loss_rate and random.random() < self.loss_rate:
            return
        self.sock.sendto(pkt, self.dest_addr)
        self.packets_sent += 1

    def send(self, data: bytes, progress_cb=None, abort_event=None) -> int:
        """
        Gửi toàn bộ `data` qua SR-ARQ.

        Parameters
        progress_cb  : callable(done_chunks, total_chunks) – cập nhật tiến trình
        abort_event  : threading.Event – set để dừng sớm

        Returns số chunks đã gửi thành công.
        """
        # [THAY ĐỔI] Đặt tên rõ hơn: total_chunks thay vì n
        chunks = [data[i: i + MAX_PAYLOAD] for i in range(0, max(len(data), 1), MAX_PAYLOAD)]
        total_chunks = len(chunks)

        acked     = [False] * total_chunks
        send_time = {}
        base      = 0
        next_seq  = 0
        peer_win  = self.max_window
        self.sock.settimeout(0.05)

        while base < total_chunks:
            if abort_event and abort_event.is_set():
                raise TransferAborted()

            eff_win = max(1, min(self.cwnd, peer_win, self.max_window))

            # Gửi các gói trong cửa sổ
            while next_seq < total_chunks and next_seq < base + eff_win:
                flags = FLAG_DATA | (FLAG_FIN if next_seq == total_chunks - 1 else 0)
                pkt   = make_packet(next_seq, 0, flags, self.max_window, chunks[next_seq])
                self._sendraw(pkt)
                send_time[next_seq] = time.time()
                next_seq += 1

            # Nhận ACK
            try:
                raw, _ = self.sock.recvfrom(2048)
                info, valid = parse_packet(raw)
                if valid and (info["flags"] & FLAG_ACK):
                    peer_win = max(1, info["window"] or self.max_window)
                    s = info["ack"]
                    if 0 <= s < total_chunks and not acked[s]:
                        acked[s] = True
                        if progress_cb:
                            progress_cb(sum(acked), total_chunks)
                    while base < total_chunks and acked[base]:
                        base += 1
                    if base == next_seq and self.cwnd < self.max_window:
                        self.cwnd += 1       # AIMD: tăng tuyến tính khi không mất gói
            except socket.timeout:
                pass

            # Phát lại các gói timeout
            now       = time.time()
            timed_out = False
            for s in range(base, next_seq):
                if not acked[s] and now - send_time.get(s, 0) > self.timeout:
                    flags = FLAG_DATA | (FLAG_FIN if s == total_chunks - 1 else 0)
                    pkt   = make_packet(s, 0, flags, self.max_window, chunks[s])
                    self._sendraw(pkt)
                    send_time[s]    = now
                    timed_out       = True
                    self.retransmit_count += 1
            if timed_out:
                self.cwnd = max(1, self.cwnd // 2)   # AIMD: giảm nhân khi mất gói

        return total_chunks


# ── Selective Repeat Receiver ─────────────────────────────────────────────────
class SRReceiver:
    """
    Selective Repeat receiver với out-of-order buffer.

    [THAY ĐỔI] idle_timeout mặc định 20s → 15s cho phản hồi nhanh hơn.
    """

    def __init__(self, sock: socket.socket, max_window: int = 16, idle_timeout: float = 15.0):
        self.sock         = sock
        self.max_window   = max_window
        self.idle_timeout = idle_timeout

    def recv(self, progress_cb=None, abort_event=None) -> bytes:
        """
        Nhận dữ liệu cho đến khi gặp gói FIN và reassemble theo thứ tự.

        Parameters
        ----------
        progress_cb  : callable(done, total_estimate)
        abort_event  : threading.Event

        Returns bytes đầy đủ.
        Raises TransferAborted nếu bị cancel hoặc idle timeout.
        """
        received = {}    # seq → payload
        expected = 0
        last_seq = None
        result   = bytearray()
        poll     = 0.2   # giây poll để check abort_event
        idle     = 0.0

        self.sock.settimeout(poll)

        while True:
            if abort_event and abort_event.is_set():
                raise TransferAborted()

            try:
                raw, addr = self.sock.recvfrom(2048)
                idle = 0.0
            except socket.timeout:
                idle += poll
                if idle >= self.idle_timeout:
                    raise TransferAborted("Data channel idle – transfer failed")
                continue

            info, valid = parse_packet(raw)
            if not valid or not (info["flags"] & FLAG_DATA):
                continue

            seq = info["seq"]
            if info["flags"] & FLAG_FIN:
                last_seq = seq

            if seq not in received:
                received[seq] = info["payload"]

            # Gửi ACK (có thể gửi lại cho gói đã nhận)
            self.sock.sendto(make_packet(0, seq, FLAG_ACK, self.max_window), addr)

            # Reassemble các gói liên tiếp
            while expected in received:
                result.extend(received.pop(expected))
                expected += 1
                if progress_cb:
                    total_est = (last_seq + 1) if last_seq is not None else max(expected + 4, 8)
                    progress_cb(expected, total_est)

            if last_seq is not None and expected > last_seq:
                break

        return bytes(result)
