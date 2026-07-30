#!/usr/bin/env python3
"""
client/client.py
CloudVault Hybrid FTP Client
- Control channel: TCP
- Data channel: UDP + Selective Repeat RDT
- Supports Active / Passive mode
- Binary + ASCII
- Auto SHA-256 verify after put/get

Usage:
    python3 client.py <HOST> [PORT]
"""

#!/usr/bin/env python3
"""
client/client.py
CloudVault Hybrid FTP Client
"""

import hashlib
import os
import socket
import sys
from typing import Optional, Tuple


CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))          # .../client
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)                       # .../Socket-Programming

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Debug (có thể xóa sau khi chạy được)
print("PROJECT_ROOT =", PROJECT_ROOT)
print("sys.path[0]  =", sys.path[0])
print("common exists =", os.path.isdir(os.path.join(PROJECT_ROOT, "common")))

from common.rdt import (
    SRSender, SRReceiver,
    handshake_active, handshake_passive,
    HandshakeError, TransferAborted
)

# ------------------------------------------------------------------ #
# Progress bar
# ------------------------------------------------------------------ #
_last_pct = {}

def _print_progress(done: int, total: int, label: str = "progress"):
    total = max(total, 1)
    pct = min(100, int(done * 100 / total))
    if pct != _last_pct.get(label, -1) or done >= total:
        _last_pct[label] = pct
        bar = "#" * (pct // 4) + "-" * (25 - pct // 4)
        sys.stdout.write(f"\r  [{bar}] {pct:3d}%  ({done}/{total}) {label}")
        sys.stdout.flush()
        if done >= total:
            sys.stdout.write("\n")


# ------------------------------------------------------------------ #
# Hybrid FTP Client
# ------------------------------------------------------------------ #
class HybridFTPClient:
    def __init__(self, host: str, port: int = 2121):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(30.0)
        self.sock.connect((host, port))
        self.buf = b""
        self.mode = "passive"      # "active" | "passive"
        self.type_mode = "I"       # "A" | "I"
        print(self._read_reply().strip())

    # -------------------- Control channel helpers -------------------- #
    def _read_line(self) -> str:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("Server closed the connection.")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode(errors="ignore")

    def _read_reply(self) -> str:
        """Read exactly one reply line."""
        return self._read_line()

    def _read_multiline(self) -> str:
        """Used for LIST / NLST (150 + body + 226)."""
        lines = [self._read_line()]
        while True:
            nxt = self._read_line()
            lines.append(nxt)
            if len(nxt) >= 3 and nxt[:3].isdigit() and nxt[3:4] == " ":
                break
        return "\r\n".join(lines)

    def send_cmd(self, line: str) -> str:
        self.sock.sendall((line.strip() + "\r\n").encode())
        cmd = line.strip().split(" ", 1)[0].upper()
        if cmd in ("LIST", "NLST"):
            return self._read_multiline()
        return self._read_reply()

    # -------------------- Data channel -------------------- #
    def _open_data_channel(self) -> Tuple[socket.socket, Optional[Tuple[str, int]]]:
        """
        Return (udp_sock, peer_addr_or_None)

        - Active  (PORT): client listens -> peer_addr = None
        - Passive (PASV): client knows server address -> peer_addr = (ip, port)
        """
        if self.mode == "active":
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 0))
            my_ip = self.sock.getsockname()[0]
            if my_ip.startswith("127.") or my_ip == "0.0.0.0":
                my_ip = "127.0.0.1"
            my_port = udp.getsockname()[1]
            octets = my_ip.split(".") + [str(my_port // 256), str(my_port % 256)]
            print(self.send_cmd(f"PORT {','.join(octets)}").strip())
            return udp, None
        else:
            reply = self.send_cmd("PASV")
            print(reply.strip())
            try:
                inside = reply[reply.find("(") + 1 : reply.find(")")]
                nums = [int(x) for x in inside.split(",")]
                ip = ".".join(str(x) for x in nums[:4])
                port = nums[4] * 256 + nums[5]
            except Exception as e:
                raise RuntimeError(f"Cannot parse PASV reply: {reply}") from e
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 0))
            return udp, (ip, port)

    @staticmethod
    def _handshake(udp: socket.socket, peer_hint: Optional[Tuple[str, int]]):
        if peer_hint is None:
            # FTP Active -> client is passive side (wait for SYN)
            return handshake_passive(udp)
        # FTP Passive -> client is active side (send SYN first)
        return handshake_active(udp, peer_hint)

    # -------------------- put / get -------------------- #
    def put(self, local_path: str, remote_name: str = None,
            window: int = 16, timeout: float = 0.4):
        if not os.path.isfile(local_path):
            print(f"  ! Local file not found: {local_path}")
            return

        remote_name = remote_name or os.path.basename(local_path)
        with open(local_path, "rb") as f:
            data = f.read()
        local_hash = hashlib.sha256(data).hexdigest()

        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            print(f"  ! Cannot open data channel: {e}")
            return

        reply150 = self.send_cmd(f"STOR {remote_name}")
        print(reply150.strip())

        try:
            peer = self._handshake(udp, peer_hint)
            sender = SRSender(udp, peer, max_window=window, timeout=timeout)
            sender.send(data, progress_cb=lambda d, t: _print_progress(d, t, "upload"))
            print(self._read_reply().strip())          # 226
        except HandshakeError as e:
            print(f"  ! Handshake failed: {e}")
        except TransferAborted:
            print("  ! Transfer aborted")
        except Exception as e:
            print(f"  ! Upload error: {e}")
        finally:
            udp.close()

        remote_hash_reply = self.send_cmd(f"HASH {remote_name}")
        self._compare_hash(local_hash, remote_hash_reply)

    def get(self, remote_name: str, local_path: str = None, window: int = 16):
        local_path = local_path or remote_name

        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            print(f"  ! Cannot open data channel: {e}")
            return

        print(self.send_cmd(f"RETR {remote_name}").strip())

        try:
            peer = self._handshake(udp, peer_hint)
            receiver = SRReceiver(udp, max_window=window)
            data = receiver.recv(progress_cb=lambda d, t: _print_progress(d, t, "download"))
            with open(local_path, "wb") as f:
                f.write(data)
            print(self._read_reply().strip())          # 226
        except HandshakeError as e:
            print(f"  ! Handshake failed: {e}")
            return
        except TransferAborted:
            print("  ! Transfer aborted")
            return
        except Exception as e:
            print(f"  ! Download error: {e}")
            return
        finally:
            udp.close()

        local_hash = hashlib.sha256(data).hexdigest()
        remote_hash_reply = self.send_cmd(f"HASH {remote_name}")
        self._compare_hash(local_hash, remote_hash_reply)

    @staticmethod
    def _compare_hash(local_hash: str, remote_hash_reply: str):
        print(f"  {remote_hash_reply.strip()}")
        upper = remote_hash_reply.upper()
        if "SHA256" in upper or "MD5" in upper:
            remote_hash = remote_hash_reply.strip().split()[-1]
            status = "OK - integrity verified" if remote_hash == local_hash else "MISMATCH!"
            print(f"  local  {local_hash}")
            print(f"  remote {remote_hash}")
            print(f"  >> {status}")
        else:
            print("  (Server did not return a hash)")


# ------------------------------------------------------------------ #
# Alias & REPL
# ------------------------------------------------------------------ #
ALIASES = {
    "ls": "LIST",
    "dir": "LIST",
    "cd": "CWD",
    "mkdir": "MKD",
    "rmdir": "RMD",
    "rm": "DELE",
    "del": "DELE",
    "pwd": "PWD",
    "size": "SIZE",
    "mdtm": "MDTM",
    "hash": "HASH",
    "stat": "STAT",
    "noop": "NOOP",
}


def repl(host: str, port: int):
    client = HybridFTPClient(host, port)
    print("=" * 60)
    print("  CloudVault Hybrid FTP Client")
    print("  Type 'help' for commands")
    print("=" * 60)

    while True:
        try:
            line = input("cloudvault> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not line:
            continue

        low = line.lower()

        if low in ("quit", "exit", "bye"):
            try:
                print(client.send_cmd("QUIT").strip())
            except Exception:
                pass
            break

        if low.startswith("mode "):
            m = low.split(maxsplit=1)[1]
            if m in ("active", "passive"):
                client.mode = m
                print(f"  -> Data channel mode set to: {m}")
            else:
                print("  usage: mode active | passive")
            continue

        if low.startswith("type "):
            t = low.split(maxsplit=1)[1].upper()
            if t in ("A", "I"):
                client.type_mode = t
                print(client.send_cmd(f"TYPE {t}").strip())
            else:
                print("  usage: type A | I")
            continue

        if low.startswith("put "):
            args = line.split()[1:]
            if not args:
                print("  usage: put <local_file> [remote_name]")
            else:
                client.put(*args)
            continue

        if low.startswith("get "):
            args = line.split()[1:]
            if not args:
                print("  usage: get <remote_file> [local_name]")
            else:
                client.get(*args)
            continue

        if low == "help":
            print("""
  -- Local commands ---------------------------------------
  mode active|passive     Set Active / Passive mode
  type A|I                ASCII / Binary
  put <local> [remote]    Upload file
  get <remote> [local]    Download file
  quit / exit             Exit

  -- Aliases (sent to server) -----------------------------
  ls / dir                LIST
  cd <path>               CWD
  mkdir <dir>             MKD
  rmdir <dir>             RMD
  rm / del <file>         DELE
  pwd                     PWD
  size <file>             SIZE
  mdtm <file>             MDTM
  hash <file>             HASH
  rename <old> <new>      RNFR + RNTO

  -- Raw FTP commands -------------------------------------
  USER, PASS, LIST, NLST, STAT, NOOP, HELP, ABOR, ...
""")
            continue

        parts = line.split(maxsplit=1)
        verb = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""

        if verb == "rename" and " " in rest:
            old, new = rest.split(maxsplit=1)
            print(client.send_cmd(f"RNFR {old}").strip())
            print(client.send_cmd(f"RNTO {new}").strip())
            continue

        if verb in ALIASES:
            cmd = f"{ALIASES[verb]} {rest}".strip()
            print(client.send_cmd(cmd).strip())
        else:
            print(client.send_cmd(line).strip())


if __name__ == "__main__":
    # Default to localhost if no argument given
    host = sys.argv[1] if len(sys.argv) >= 2 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) >= 3 else 2121

    print(f"Connecting to {host}:{port} ...")
    try:
        repl(host, port)
    except ConnectionRefusedError:
        print(f"Cannot connect to {host}:{port}")
        print("Make sure the server is running.")
    except Exception as e:
        print(f"Fatal error: {e}")