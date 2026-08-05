#!/usr/bin/env python3
"""
client/client.py
Hybrid FTP Client

- Control channel: TCP
- Data channel   : UDP + Selective Repeat RDT
- Active / Passive mode
- Binary + ASCII (TYPE I / TYPE A)
- SHA-256 integrity check after STOR/RETR
- ABOR mid-transfer (type ABOR or Ctrl+C while transferring)
"""
import hashlib
import os
import select
import socket
import sys
import threading
from typing import Optional, Tuple

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    class Fore:
        GREEN = RED = YELLOW = CYAN = MAGENTA = BLUE = WHITE = RESET = ""
    class Style:
        BRIGHT = RESET_ALL = ""

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from common.rdt import (
    SRSender,
    SRReceiver,
    handshake_active,
    handshake_passive,
    HandshakeError,
    TransferAborted,
)
from common.utils import to_net_ascii, from_net_ascii

_last_progress = {}


def _print_progress(done: int, total: int, label: str = "progress"):
    if total is None or total <= 0:
        total = max(done, 1)
    pct = min(100, int(done * 100 / total)) if total else 0
    key = label
    if _last_progress.get(key) == pct and pct < 100:
        return
    _last_progress[key] = pct
    bar_len = 30
    filled = int(bar_len * pct / 100)
    bar = "█" * filled + "░" * (bar_len - filled)
    sys.stdout.write(
        f"\r  {Fore.GREEN}{label:8} [{bar}] {pct:3d}% ({done}/{total}){Style.RESET_ALL}   "
    )
    sys.stdout.flush()
    if pct >= 100:
        sys.stdout.write("\n")
        _last_progress[key] = -1


def _color_reply(reply: str) -> str:
    code = reply[:3] if len(reply) >= 3 else ""
    if code.startswith("2"):
        return Fore.GREEN + reply + Style.RESET_ALL
    if code.startswith("1") or code.startswith("3"):
        return Fore.YELLOW + reply + Style.RESET_ALL
    if code.startswith("4") or code.startswith("5"):
        return Fore.RED + reply + Style.RESET_ALL
    return reply


class HybridFTPClient:
    def __init__(self, host: str, port: int = 21):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(30.0)
        self.sock.connect((host, port))
        self.buf = b""
        self.mode = "passive"
        self.type_mode = "I"
        print(_color_reply(self._read_reply().strip()))

    def _drain_replies(self, timeout=0.3):
        self.sock.settimeout(timeout)
        try:
            while True:
                line = self._read_line()
                if not line:
                    break
        except Exception:
            pass
        finally:
            self.sock.settimeout(30.0)

    def _read_line(self) -> str:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("Server closed the connection.")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode(errors="ignore")

    def _read_reply(self) -> str:
        return self._read_line()

    def _read_multiline(self) -> str:
        first = self._read_line()
        if len(first) < 4 or first[3] != "-":
            return first
        code = first[:3]
        lines = [first]
        while True:
            line = self._read_line()
            lines.append(line)
            if line.startswith(code + " "):
                break
        return "\r\n".join(lines)

    def send_cmd_raw(self, line: str) -> str:
        self.sock.sendall((line.strip() + "\r\n").encode())
        return self._read_reply()

    def send_cmd(self, line: str) -> str:
        return self.send_cmd_raw(line)

    def _open_data_channel(self) -> Tuple[socket.socket, Optional[Tuple[str, int]]]:
        if self.mode == "active":
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 0))
            my_ip = self.sock.getsockname()[0]
            if my_ip.startswith("127.") or my_ip == "0.0.0.0":
                my_ip = "127.0.0.1"
            my_port = udp.getsockname()[1]
            octets = my_ip.split(".") + [str(my_port // 256), str(my_port % 256)]
            self.send_cmd(f"PORT {','.join(octets)}")
            return udp, None
        else:
            reply = self.send_cmd("PASV")
            try:
                inside = reply[reply.find("(") + 1: reply.find(")")]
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
            return handshake_passive(udp)
        return handshake_active(udp, peer_hint)

    def execute_data_cmd(self, line: str):
        """Transfer in background thread so user can type ABOR / Ctrl+C."""
        parts = line.strip().split(maxsplit=1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd in ("STOR", "APPE", "STOU"):
            if not arg or not os.path.isfile(arg):
                print(f"  ! Local file not found: {arg}")
                return

        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            print(f"  ! Cannot open data channel: {e}")
            return

        reply150 = self.send_cmd_raw(line)
        print(_color_reply(reply150.strip()))
        if not reply150.startswith("1"):
            udp.close()
            return

        abort_event = threading.Event()
        result = {
            "data": None,
            "transfer_ok": False,
            "remote_name": os.path.basename(arg) if arg else arg,
            "error": None,
            "aborted": False,
        }
        type_mode = self.type_mode

        def worker():
            try:
                peer = self._handshake(udp, peer_hint)

                if cmd in ("LIST", "NLST"):
                    receiver = SRReceiver(udp, max_window=16)
                    data = receiver.recv(abort_event=abort_event)
                    result["data"] = data
                    result["transfer_ok"] = True

                elif cmd == "RETR":
                    receiver = SRReceiver(udp, max_window=16)
                    data = receiver.recv(
                        progress_cb=lambda d, t: _print_progress(d, t, "download"),
                        abort_event=abort_event,
                    )
                    if type_mode == "A" and data is not None:
                        data = from_net_ascii(data)
                    local_name = arg or "downloaded_file"
                    with open(local_name, "wb") as f:
                        f.write(data)
                    result["data"] = data
                    result["transfer_ok"] = True
                    result["remote_name"] = arg

                elif cmd in ("STOR", "APPE", "STOU"):
                    with open(arg, "rb") as f:
                        data = f.read()
                    if type_mode == "A":
                        data = to_net_ascii(data)
                    sender = SRSender(udp, peer, max_window=16)
                    sender.send(
                        data,
                        progress_cb=lambda d, t: _print_progress(d, t, "upload"),
                        abort_event=abort_event,
                    )
                    result["data"] = data
                    result["transfer_ok"] = True
                    result["remote_name"] = os.path.basename(arg)

            except TransferAborted:
                result["aborted"] = True
            except HandshakeError as e:
                result["error"] = f"handshake: {e}"
            except Exception as e:
                result["error"] = str(e)
            finally:
                try:
                    udp.close()
                except Exception:
                    pass

        t = threading.Thread(target=worker, daemon=True)
        t.start()

        print(
            Fore.YELLOW
            + "  (Type ABOR + Enter, or Ctrl+C, to abort transfer)"
            + Style.RESET_ALL
        )

        abor_sent = False
        try:
            while t.is_alive():
                try:
                    ready, _, _ = select.select([sys.stdin], [], [], 0.25)
                except (ValueError, OSError):
                    t.join(timeout=0.25)
                    continue
                if not ready:
                    continue
                try:
                    user_line = sys.stdin.readline()
                except Exception:
                    break
                if not user_line:
                    break
                user_cmd = user_line.strip().upper()
                if user_cmd == "ABOR" or user_cmd.startswith("ABOR "):
                    abor_sent = True
                    abort_event.set()
                    try:
                        self.sock.sendall(b"ABOR\r\n")
                    except Exception:
                        pass
                    print("  -> ABOR sent")
                    break
        except KeyboardInterrupt:
            abor_sent = True
            abort_event.set()
            try:
                self.sock.sendall(b"ABOR\r\n")
            except Exception:
                pass
            print("\n  -> ABOR sent (Ctrl+C)")

        t.join(timeout=30.0)

        try:
            self.sock.settimeout(2.0)
            while True:
                try:
                    reply = self._read_reply()
                    print(_color_reply(reply.strip()))
                    code = reply[:3] if len(reply) >= 3 else ""
                    if code and code[0] in ("2", "4", "5"):
                        if code == "426":
                            try:
                                reply2 = self._read_reply()
                                print(_color_reply(reply2.strip()))
                            except Exception:
                                pass
                        break
                except Exception:
                    break
        finally:
            self.sock.settimeout(30.0)

        if result["aborted"] or abor_sent:
            print("  ! Transfer aborted")
            return

        if result["error"]:
            if "handshake" in str(result["error"]):
                print(f"  ! Handshake failed: {result['error']}")
            else:
                print(f"  ! Data transfer error: {result['error']}")
            return

        if cmd in ("LIST", "NLST") and result["data"] is not None:
            print(result["data"].decode("utf-8", errors="ignore"))

        if (
            result["transfer_ok"]
            and cmd in ("RETR", "STOR", "APPE", "STOU")
            and result["data"] is not None
        ):
            local_hash = hashlib.sha256(result["data"]).hexdigest()
            try:
                remote_hash_reply = self.send_cmd(f"HASH {result['remote_name']}")
                self._compare_hash(local_hash, remote_hash_reply)
            except Exception as e:
                print(f"  ! Hash check failed: {e}")

    @staticmethod
    def _compare_hash(local_hash: str, remote_hash_reply: str):
        print(" " + _color_reply(remote_hash_reply.strip()))
        upper = remote_hash_reply.upper()
        if "SHA256" in upper or "MD5" in upper:
            remote_hash = remote_hash_reply.strip().split()[-1]
            if remote_hash.lower() == local_hash.lower():
                print(
                    Fore.GREEN
                    + Style.BRIGHT
                    + "  ✓ Integrity verified (SHA-256 matched)"
                    + Style.RESET_ALL
                )
            else:
                print(
                    Fore.RED
                    + Style.BRIGHT
                    + "  ✗ INTEGRITY MISMATCH!"
                    + Style.RESET_ALL
                )
                print(f"    local : {local_hash}")
                print(f"    remote: {remote_hash}")
        else:
            print("  (Server did not return a hash)")


DATA_COMMANDS = {"LIST", "NLST", "RETR", "STOR", "APPE", "STOU"}


def repl(host: str, port: int):
    client = HybridFTPClient(host, port)
    print()
    INNER = 58

    def box_line(text: str) -> str:
        text = text[:INNER].ljust(INNER)
        return Fore.CYAN + Style.BRIGHT + "║" + text + "║"

    print(Fore.CYAN + Style.BRIGHT + "╔" + "═" * INNER + "╗")
    print(box_line("HYBRID FTP CLIENT  •  TCP + UDP/RDT".center(INNER)))
    print(Fore.CYAN + Style.BRIGHT + "╠" + "═" * INNER + "╣")
    print(box_line(f"  Server : {host}:{port}"))
    print(Fore.CYAN + Style.BRIGHT + "╚" + "═" * INNER + "╝")
    print(Fore.YELLOW + "  Type HELP for commands  |  QUIT to exit")
    print(Fore.YELLOW + "  mode active|passive     |  TYPE A|I")
    print()

    while True:
        try:
            line = input(
                Fore.CYAN + Style.BRIGHT + "FTP" + Fore.WHITE + "> " + Style.RESET_ALL
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not line:
            continue

        parts = line.split(maxsplit=1)
        cmd_upper = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd_upper == "QUIT":
            try:
                client._drain_replies()
                print(_color_reply(client.send_cmd_raw("QUIT").strip()))
            except Exception:
                pass
            break

        if cmd_upper == "MODE" and arg.lower() in ("active", "passive"):
            client.mode = arg.lower()
            print(f"  -> data-channel mode = {client.mode}")
            continue
        if cmd_upper == "MODE":
            print(_color_reply(client.send_cmd_raw(line).strip()))
            continue

        if cmd_upper == "PORT":
            client.mode = "active"
            print("200 Switching to Active mode.")
            print(" (Client sends real PORT automatically on next data command)")
            continue

        if cmd_upper == "TYPE":
            t = arg.upper().strip()
            if t in ("A", "I"):
                client.type_mode = t
            print(_color_reply(client.send_cmd_raw(line).strip()))
            continue

        if cmd_upper in DATA_COMMANDS:
            client.execute_data_cmd(line)
        else:
            client.sock.sendall((line.strip() + "\r\n").encode())
            if cmd_upper in ("STAT", "HELP"):
                print(_color_reply(client._read_multiline().strip()))
            else:
                print(_color_reply(client._read_reply().strip()))


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) >= 2 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) >= 3 else 21
    print(f"Connecting to {host}:{port} ...")
    try:
        repl(host, port)
    except ConnectionRefusedError:
        print(f"Cannot connect to {host}:{port}")
        print("Make sure the server is running.")
    except Exception as e:
        print(f"Fatal error: {e}")