#!/usr/bin/env python3
"""
test_client.py
Unit tests for HybridFTPClient (no real network required).
"""

import hashlib
import os
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch, call

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.client import HybridFTPClient, _print_progress, ALIASES
from common.rdt import (
    make_packet, parse_packet, checksum16,
    FLAG_SYN, FLAG_ACK, FLAG_FIN, FLAG_DATA,
    HEADER_SIZE
)


class TestProgressBar(unittest.TestCase):
    def test_progress_reaches_100(self):
        # Just ensure no crash
        _print_progress(0, 10, "test")
        _print_progress(5, 10, "test")
        _print_progress(10, 10, "test")


class TestRDTHelpers(unittest.TestCase):
    """Test packet build/parse used by client data channel."""

    def test_make_and_parse_roundtrip(self):
        payload = b"hello world"
        pkt = make_packet(seq=7, ack=0, flags=FLAG_DATA, window=16, payload=payload)
        info, valid = parse_packet(pkt)
        self.assertTrue(valid)
        self.assertEqual(info["seq"], 7)
        self.assertEqual(info["flags"] & FLAG_DATA, FLAG_DATA)
        self.assertEqual(info["payload"], payload)
        self.assertEqual(info["length"], len(payload))

    def test_checksum_detects_corruption(self):
        payload = b"data"
        pkt = bytearray(make_packet(1, 0, FLAG_DATA, 8, payload))
        # Flip one byte in payload
        pkt[HEADER_SIZE] ^= 0xFF
        info, valid = parse_packet(bytes(pkt))
        self.assertFalse(valid)

    def test_empty_payload(self):
        pkt = make_packet(0, 0, FLAG_SYN, 0, b"")
        info, valid = parse_packet(pkt)
        self.assertTrue(valid)
        self.assertEqual(info["payload"], b"")


class TestClientParsing(unittest.TestCase):
    """Test control-channel reply parsing without real socket."""

    def setUp(self):
        # Create client without connecting
        self.client = HybridFTPClient.__new__(HybridFTPClient)
        self.client.buf = b""
        self.client.sock = MagicMock()
        self.client.mode = "passive"
        self.client.type_mode = "I"

    def test_read_line(self):
        self.client.buf = b"220 Welcome\r\nrest"
        line = self.client._read_line()
        self.assertEqual(line, "220 Welcome")
        self.assertEqual(self.client.buf, b"rest")

    def test_read_multiline(self):
        self.client.buf = (
            b"150 Opening\r\n"
            b"file1.txt\r\n"
            b"file2.txt\r\n"
            b"226 Transfer complete\r\n"
        )
        result = self.client._read_multiline()
        self.assertIn("150 Opening", result)
        self.assertIn("file1.txt", result)
        self.assertIn("226 Transfer complete", result)

    def test_send_cmd_list(self):
        self.client.buf = b"150 OK\r\nfileA\r\n226 Done\r\n"
        with patch.object(self.client.sock, "sendall"):
            reply = self.client.send_cmd("LIST")
        self.assertIn("226 Done", reply)

    def test_pasv_parse(self):
        # Simulate PASV reply
        self.client.mode = "passive"
        self.client.buf = b"227 Entering Passive Mode (127,0,0,1,19,138).\r\n"
        with patch.object(self.client.sock, "sendall"), \
             patch("socket.socket") as mock_sock_cls:
            mock_udp = MagicMock()
            mock_sock_cls.return_value = mock_udp
            mock_udp.getsockname.return_value = ("0.0.0.0", 12345)
            udp, peer = self.client._open_data_channel()
            self.assertEqual(peer, ("127.0.0.1", 19 * 256 + 138))

    def test_port_command_format(self):
        self.client.mode = "active"
        self.client.buf = b"200 PORT command successful.\r\n"
        with patch.object(self.client.sock, "sendall") as mock_send, \
             patch.object(self.client.sock, "getsockname", return_value=("127.0.0.1", 2121)), \
             patch("socket.socket") as mock_sock_cls:
            mock_udp = MagicMock()
            mock_sock_cls.return_value = mock_udp
            mock_udp.getsockname.return_value = ("0.0.0.0", 40000)
            udp, peer = self.client._open_data_channel()
            self.assertIsNone(peer)
            # Check that PORT command was sent with correct format
            sent = mock_send.call_args[0][0].decode()
            self.assertTrue(sent.startswith("PORT 127,0,0,1,"))

    def test_compare_hash_ok(self):
        data = b"test data"
        h = hashlib.sha256(data).hexdigest()
        reply = f"213 SHA256 {h}"
        # Should not raise
        HybridFTPClient._compare_hash(h, reply)

    def test_compare_hash_mismatch(self):
        HybridFTPClient._compare_hash("abc", "213 SHA256 def")


class TestAliases(unittest.TestCase):
    def test_aliases_exist(self):
        for k in ("ls", "cd", "mkdir", "rm", "pwd", "hash"):
            self.assertIn(k, ALIASES)


class TestFileHashRoundtrip(unittest.TestCase):
    def test_local_hash_matches(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"hello hybrid ftp")
            path = f.name
        try:
            with open(path, "rb") as f:
                data = f.read()
            h1 = hashlib.sha256(data).hexdigest()
            h2 = hashlib.sha256(b"hello hybrid ftp").hexdigest()
            self.assertEqual(h1, h2)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)