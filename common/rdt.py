"""
rdt.py
Custom application-layer Reliable Data Transfer (RDT) protocol built directly
on top of raw UDP sockets

Author: Huynh Phuc Nguyen
Date: 07-28-2026

"""

import socket
import struct
import time
import random


MAX_PAYLOAD = 1024
# | SEQ (4B) | ACK (4B) | FLAGS (1B) | WINDOW (2B) | LENGTH (2B) | CHK (2B) |
HEADER_FMT = "!IIBHHH"          # seq, ack, flags, window, length, checksum
HEADER_SIZE = struct.calcsize(HEADER_FMT)   # 15 bytes

FLAG_SYN = 0x01
FLAG_ACK = 0x02
FLAG_FIN = 0x04
FLAG_DATA = 0x08
def checksum16(data: bytes) -> int:
    """
    Compute a 16-bit Internet checksum.

    The sender computes this checksum over the header and payload,
    then stores the result in the checksum field.

    The receiver recomputes the checksum. If the calculated value
    differs from the received checksum, the packet is considered
    corrupted and must be discarded or retransmitted.
    """

    length = len(data)

    # If the data length is odd, append one padding byte (0x00)
    # so it can be processed as 16-bit words.
    if length % 2:
        data += b"\x00"

    total = 0

    for i in range(0, len(data), 2):

        # Combine two bytes into one 16-bit integer.
        # Example:
        #   0x01 0x02 -> 0x0102
        word = (data[i] << 8) + data[i + 1]

        # Add to the running sum.
        total += word

        # Fold carry bits back into the lower 16 bits
        # (one's complement addition).
        total = (total & 0xFFFF) + (total >> 16)

    # Return one's complement of the final sum.
    return (~total) & 0xFFFF

def make_packet(seq: int, ack: int,flags: int,window: int,payload: bytes = b"") -> bytes:
    """
    Build a packet consisting of a header and payload.

    Arguments:
        seq (int):
            Packet sequence number.

        ack (int):
            Acknowledgment number.

        flags (int):
            Control flags (SYN, ACK, FIN, DATA).

        window (int):
            Advertised receiver window size.

        payload (bytes):
            Packet payload.

    Returns:
        bytes:
            Serialized packet (header + payload).
    """

    # Payload length
    length = len(payload)

    # Build header without checksum.
    # The checksum field is excluded because its value
    # is computed afterward.
    partial = struct.pack("!IIBHH",seq,ack,flags,window,length)

    # Compute checksum over header (without checksum field)
    # and payload.
    chk = checksum16(partial + payload)

    # Build complete header including checksum.
    header = struct.pack(HEADER_FMT,seq,ack,flags,window,length,chk)

    # Return complete packet.
    return header + payload

def parse_packet(raw: bytes):
    """
    Receive a raw byte stream, extract packet fields,
    verify checksum, and return packet information.
    """

    # Packet must be large enough to contain the header.
    if len(raw) < HEADER_SIZE:
        return None, False

    # Extract header fields.
    seq, ack, flags, window, length, chk = struct.unpack(
        HEADER_FMT,
        raw[:HEADER_SIZE]
    )

    # Extract payload.
    payload = raw[HEADER_SIZE:HEADER_SIZE + length]

    # Rebuild header without checksum.
    partial = struct.pack(
        "!IIBHH",
        seq,
        ack,
        flags,
        window,
        length
    )

    # Compute checksum.
    calculated_checksum = checksum16(partial + payload)

    # Validate packet.
    valid = (
        calculated_checksum == chk and
        len(payload) == length
    )

    # Store parsed packet information.
    info = {
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "window": window,
        "length": length,
        "payload": payload
    }

    return info, valid

# Raised when a file transfer is aborted unexpectedly.
class TransferAborted(Exception):
    pass


# Raised when the connection handshake fails.
class HandshakeError(Exception):
    pass



"""
# Handshake helpers -- used for both PORT (active) and PASV (passive) data
# channels. Whoever calls handshake_active() is the side that knows the
# peer's address in advance (mirrors the server "connecting back" to the
# client's advertised PORT). Whoever calls handshake_passive() is waiting
# for an unknown peer to connect first (mirrors PASV semantics).
"""
def handshake_active(sock, peer_addr, retries=8, timeout=1.0):
    sock.settimeout(timeout)
    for _ in range(retries):
        sock.sendto(make_packet(0, 0, FLAG_SYN, 0), peer_addr)          # 1) SYN
        try:
            raw, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        info, valid = parse_packet(raw)
        if valid and info["flags"] & FLAG_SYN and info["flags"] & FLAG_ACK:
            sock.sendto(make_packet(0, 0, FLAG_ACK, 0), addr)           # 3) ACK cuối
            return addr
    raise HandshakeError("Handshake timed out (active mode)")


def handshake_passive(sock, timeout=30.0, ack_retries=8, ack_wait=1.0):
    sock.settimeout(timeout)
    while True:
        raw, addr = sock.recvfrom(2048)                                     # 1) chờ SYN
        info, valid = parse_packet(raw)
        if not (valid and info["flags"] & FLAG_SYN):
            continue

        sock.settimeout(ack_wait)                   
        for _ in range(ack_retries):                        #     (khớp nhịp với active retry mỗi 1s)
            sock.sendto(make_packet(0, 0, FLAG_SYN | FLAG_ACK, 0), addr)    # 2) SYN-ACK
            try:
                raw2, addr2 = sock.recvfrom(2048)
            except socket.timeout:
                continue                                    # timeout -> gửi lại SYN-ACK
            info2, valid2 = parse_packet(raw2)
            if valid2 and info2["flags"] & FLAG_ACK and addr2 == addr:
                return addr                                 # 3) nhận đúng ACK cuối -> xong thật

        raise HandshakeError("Handshake timed out (passive mode)")   
                                                                       #     không được im lặng quay lại while True                                       # nhận ACK cuối

# Selective Repeat sender
class SRSender:
    """
    Selective Repeat sender with AIMD congestion control.
    """

    def __init__(
        self,
        sock: socket.socket,
        dest_addr,
        max_window: int = 16,
        timeout: float = 0.4,
        loss_rate: float = 0.0
    ):
        """
        Initialize the Selective Repeat sender.

        Arguments:
            sock (socket.socket):
                UDP socket used for communication.

            dest_addr (tuple):
                Destination address (IP, port).

            max_window (int):
                Maximum sending window size.

            timeout (float):
                Retransmission timeout in seconds.

            loss_rate (float):
                Artificial packet loss rate used for testing.
        """

        self.sock = sock
        self.dest_addr = dest_addr
        self.max_window = max_window
        self.timeout = timeout
        self.loss_rate = loss_rate

        # Congestion window
        self.cwnd = 4

    def sendraw(self, pkt: bytes):
        """
        Send one packet through the UDP socket.

        Arguments:
            pkt (bytes):
                Serialized packet (header + payload).
        """

        # Simulated packet loss for testing
        if self.loss_rate and random.random() < self.loss_rate:
            return

        self.sock.sendto(pkt, self.dest_addr)

    def send(self, data: bytes, progress_cb=None, abort_event=None):
        """
        Send data reliably using Selective Repeat.

        Arguments:
            data (bytes):
                File data.

            progress_cb (callable, optional):
                Callback used to update transfer progress.

            abort_event (threading.Event, optional):
                Event used to cancel transfer.

        Returns:
            int:
                Total number of packets.
        """

        # Split data into payload-sized chunks
        chunks = []

        for i in range(0, len(data), MAX_PAYLOAD):
            chunks.append(data[i:i + MAX_PAYLOAD])

        # Empty file still needs one packet
        if not chunks:
            chunks = [b""]

        n = len(chunks)

        # ACK status of every packet
        acked = [False] * n

        # Send timestamp of every packet
        send_time = {}

        # Sliding window base
        base = 0

        # Next sequence number
        next_seq = 0

        # Receiver advertised window
        peer_window = self.max_window

        # ACK polling timeout
        self.sock.settimeout(0.05)

        while base < n:

            # Abort if requested
            if abort_event is not None and abort_event.is_set():
                raise TransferAborted()

            # Effective window size
            effective_window = max(
                1,
                min(
                    self.cwnd,
                    peer_window,
                    self.max_window
                )
            )

            # Send packets inside current window
            while (
                next_seq < n
                and
                next_seq < base + effective_window
            ):

                flags = FLAG_DATA

                # Mark the final packet
                if next_seq == n - 1:
                    flags |= FLAG_FIN

                pkt = make_packet(
                    next_seq,
                    0,
                    flags,
                    self.max_window,
                    chunks[next_seq]
                )

                self.sendraw(pkt)

                send_time[next_seq] = time.time()

                next_seq += 1

            # Receive ACK
            try:

                raw, _ = self.sock.recvfrom(2048)

                info, valid = parse_packet(raw)

                if valid and info["flags"] & FLAG_ACK:

                    # Update receiver window
                    peer_window = max(
                        1,
                        info["window"] or self.max_window
                    )

                    s = info["ack"]

                    # Mark packet as acknowledged
                    if 0 <= s < n and not acked[s]:

                        acked[s] = True

                        if progress_cb:
                            progress_cb(
                                sum(acked),
                                n
                            )

                    # Slide window
                    while base < n and acked[base]:
                        base += 1

                    # AIMD: Additive Increase
                    if (
                        base == next_seq
                        and
                        self.cwnd < self.max_window
                    ):
                        self.cwnd += 1

            except socket.timeout:
                pass

            now = time.time()

            timed_out = False

            # Retransmit timed-out packets
            for s in range(base, next_seq):

                if (
                    not acked[s]
                    and
                    now - send_time.get(s, 0) > self.timeout
                ):

                    flags = FLAG_DATA

                    if s == n - 1:
                        flags |= FLAG_FIN

                    pkt = make_packet(
                        s,
                        0,
                        flags,
                        self.max_window,
                        chunks[s]
                    )

                    self.sendraw(pkt)

                    send_time[s] = now

                    timed_out = True

            # AIMD: Multiplicative Decrease
            if timed_out:
                self.cwnd = max(
                    1,
                    self.cwnd // 2
                )

        return n

class SRReceiver:
    """
    Selective Repeat receiver.

    Receives packets individually, acknowledges every valid packet,
    buffers out-of-order packets, and reconstructs the original data
    in the correct sequence.
    """

    def __init__(self, sock: socket.socket, max_window: int = 16,
                 idle_timeout: float = 20.0):
        """
        Initialize the Selective Repeat receiver.

        Arguments:
            sock (socket.socket): UDP socket used to receive and send packets.
            max_window (int): Maximum receiver window size advertised to the sender.
            idle_timeout (float): Maximum waiting time (seconds) before aborting aninactive transfer.
        """

        # UDP socket used for communication
        self.sock = sock

        # Maximum receiver window size
        self.max_window = max_window

        # Timeout for inactive transfers
        self.idle_timeout = idle_timeout

    def recv(self, progress_cb=None, abort_event=None) -> bytes:
        """
        Receive data reliably using the Selective Repeat protocol.

        Arguments:
            progress_cb (callable, optional): Callback used to report receiving progress.
                Receives (received_packets, total_packets).

            abort_event (threading.Event, optional): Event used to cancel the transfer.

        Returns:
            bytes: Reassembled file data in the correct order.
        """

        # Buffer storing received packets indexed by sequence number
        received = {}

        # Next expected sequence number
        expected = 0

        # Sequence number of the final packet (determined by FIN)
        last_seq = None

        # Buffer used to reconstruct the original file
        result = bytearray()

        # Set socket timeout for idle detection
        self.sock.settimeout(self.idle_timeout)

        # Continue until the complete file has been received
        while True:

            # Abort transfer if requested
            if abort_event is not None and abort_event.is_set():
                raise TransferAborted()

            try:
                # Receive an incoming packet
                raw, addr = self.sock.recvfrom(2048)

            except socket.timeout:
                # Abort if no packets arrive within idle timeout
                raise TransferAborted("Data channel idle timeout -- transfer failed")

            # Decode and validate the received packet
            info, valid = parse_packet(raw)

            # Ignore corrupted or non-data packets
            if not valid or not (info["flags"] & FLAG_DATA):
                continue

            seq = info["seq"]

            # Record the sequence number of the last packet
            if info["flags"] & FLAG_FIN:
                last_seq = seq

            # Store packet only if it has not been received before
            if seq not in received:
                received[seq] = info["payload"]

            # Send an ACK for every correctly received packet
            ack_pkt = make_packet(
                0,
                seq,
                FLAG_ACK,
                self.max_window
            )

            self.sock.sendto(ack_pkt, addr)

            # Deliver buffered packets in sequence whenever possible
            while expected in received:

                # Append packet payload to reconstructed file
                result.extend(received.pop(expected))

                # Move to the next expected sequence number
                expected += 1

                # Update receiving progress
                if progress_cb:
                    # Chưa biết last_seq → hiện số gói đã nhận, total tạm = max(expected, 1)
                    # Đã biết last_seq → hiện đúng %
                    if last_seq is not None:
                        progress_cb(expected, last_seq + 1)
                    else:
                        progress_cb(expected, max(expected + 4, 8))  # ước lượng tạm, không ép 100%

            # Stop when all packets up to the FIN packet are received
            if last_seq is not None and expected > last_seq:
                break

        # Return reconstructed file
        return bytes(result)
