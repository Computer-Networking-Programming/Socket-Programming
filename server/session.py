"""
session.py
Per-client FTP session (one thread per TCP control connection).

- USER/PASS auth
- Directory ops + LIST/NLST
- PORT / PASV data channel
- RETR/STOR/APPE/STOU over UDP + Selective Repeat RDT
- TYPE I (binary) / TYPE A (ASCII line-ending conversion)
- HASH SHA-256 integrity
- Real ABOR mid-transfer: control socket polled while transfer runs
"""
import os
import socket
import threading
from typing import Optional, Tuple

from common.rdt import (
    SRSender,
    SRReceiver,
    handshake_active,
    handshake_passive,
    HandshakeError,
    TransferAborted,
)
from common.ftp_codes import make_reply
from common.utils import (
    safe_join,
    to_virtual_path,
    file_hash,
    mdtm_format,
    to_net_ascii,
    from_net_ascii,
)

USERS = {
    "admin": "123456",
    "user": "password",
    "anonymous": "",
}


class ClientSession:
    def __init__(self, control_sock: socket.socket, client_addr: Tuple[str, int], root_dir: str):
        self.control_sock = control_sock
        self.client_addr = client_addr
        self.root_dir = os.path.abspath(root_dir)
        self.cwd_virtual = "/"

        self.user: Optional[str] = None
        self.authenticated: bool = False

        self.data_mode: Optional[str] = None
        self.pasv_sock: Optional[socket.socket] = None
        self.active_peer_addr: Optional[Tuple[str, int]] = None

        self.type_mode: str = "I"
        self.rnfr_path: Optional[str] = None

        self.abort_event: Optional[threading.Event] = None
        self.transfer_thread: Optional[threading.Thread] = None
        self._ctrl_lock = threading.Lock()
        self._pending_ctrl = b""

    def _log(self, direction: str, message: str):
        addr = f"{self.client_addr[0]}:{self.client_addr[1]}"
        user = self.user if self.user else "-"
        print(f"  [{addr}] ({user:8}) {direction} {message}")

    def send_reply(self, code: int, extra: str = ""):
        msg = make_reply(code, extra)
        with self._ctrl_lock:
            self.control_sock.sendall(msg)
        text = msg.decode("utf-8", errors="ignore").strip()
        self._log("<<<", text)

    def run(self):
        self._log("***", "Session started")
        self.send_reply(220)
        buf = b""

        while True:
            try:
                if self._pending_ctrl:
                    buf += self._pending_ctrl
                    self._pending_ctrl = b""

                self.control_sock.settimeout(30.0)
                chunk = self.control_sock.recv(4096)
                if not chunk:
                    break
                buf += chunk

                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    cmd_str = line.decode("utf-8", errors="ignore").strip()
                    if not cmd_str:
                        continue
                    self._log(">>>", cmd_str)
                    parts = cmd_str.split(" ", 1)
                    cmd = parts[0].upper()
                    arg = parts[1] if len(parts) > 1 else ""
                    self.dispatch_command(cmd, arg)
                    if cmd == "QUIT":
                        self._log("***", "Client quit")
                        return
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError):
                self._log("***", "Client disconnected")
                break
            except Exception as e:
                self._log("***", f"Error: {e}")
                break

        self.cleanup()
        self._log("***", "Session closed")

    def cleanup(self):
        if self.abort_event:
            self.abort_event.set()
        if self.pasv_sock:
            try:
                self.pasv_sock.close()
            except Exception:
                pass
            self.pasv_sock = None
        try:
            self.control_sock.close()
        except Exception:
            pass

    def dispatch_command(self, cmd: str, arg: str):
        if cmd == "USER":
            self.user = arg
            self.send_reply(331)
            return
        if cmd == "PASS":
            if self.user in USERS and USERS[self.user] == arg:
                self.authenticated = True
                self.send_reply(230)
            else:
                self.send_reply(530)
            return
        if cmd == "QUIT":
            self.send_reply(221)
            return
        if cmd == "NOOP":
            self.send_reply(200)
            return
        if cmd == "ABOR":
            if self.abort_event is not None:
                self.abort_event.set()
                self.send_reply(226, "Abort processed.")
            else:
                self.send_reply(226, "No transfer in progress.")
            return

        if not self.authenticated:
            self.send_reply(530)
            return

        if cmd == "PWD":
            self.send_reply(257, f'"{self.cwd_virtual}" is current directory.')
        elif cmd == "CWD":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.isdir(target):
                    self.cwd_virtual = to_virtual_path(self.root_dir, target)
                    self.send_reply(250)
                else:
                    self.send_reply(550, "Failed to change directory.")
            except PermissionError:
                self.send_reply(550, "Access denied.")
        elif cmd == "CDUP":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, "..")
                self.cwd_virtual = to_virtual_path(self.root_dir, target)
                self.send_reply(250)
            except PermissionError:
                self.send_reply(550, "Access denied.")
        elif cmd == "MKD":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                os.makedirs(target, exist_ok=True)
                self.send_reply(257, f'"{to_virtual_path(self.root_dir, target)}" created.')
            except Exception:
                self.send_reply(550, "Create directory failed.")
        elif cmd in ("RMD", "DELE"):
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.isdir(target):
                    os.rmdir(target)
                elif os.path.isfile(target):
                    os.remove(target)
                else:
                    self.send_reply(550, "File or directory not found.")
                    return
                self.send_reply(250)
            except Exception as e:
                self.send_reply(550, f"Delete failed: {e}")
        elif cmd == "RNFR":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.exists(target):
                    self.rnfr_path = target
                    self.send_reply(350)
                else:
                    self.send_reply(550, "File not found.")
            except PermissionError:
                self.send_reply(550, "Access denied.")
        elif cmd == "RNTO":
            if not self.rnfr_path:
                self.send_reply(503, "Bad sequence (missing RNFR).")
                return
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                os.rename(self.rnfr_path, target)
                self.rnfr_path = None
                self.send_reply(250)
            except Exception:
                self.send_reply(550, "Rename failed.")

        elif cmd == "SIZE":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.isfile(target):
                    self.send_reply(213, str(os.path.getsize(target)))
                else:
                    self.send_reply(550, "Could not get file size.")
            except Exception:
                self.send_reply(550, "Error obtaining file size.")
        elif cmd == "MDTM":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.isfile(target):
                    self.send_reply(213, mdtm_format(target))
                else:
                    self.send_reply(550, "File not found.")
            except Exception:
                self.send_reply(550, "Error obtaining MDTM.")
        elif cmd == "HASH":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.isfile(target):
                    h_val = file_hash(target, algo="sha256")
                    self.send_reply(213, f"SHA256 {h_val}")
                else:
                    self.send_reply(550, "File not found for hash.")
            except Exception:
                self.send_reply(550, "Error calculating hash.")
        elif cmd == "STAT":
            if not arg:
                info = (
                    f"211-Hybrid FTP Server Status:\r\n"
                    f" Connected from: {self.client_addr[0]}:{self.client_addr[1]}\r\n"
                    f" Logged in as: {self.user}\r\n"
                    f" TYPE: {self.type_mode}, DATA-MODE: {self.data_mode or 'None'}\r\n"
                    f"211 End of status.\r\n"
                )
                with self._ctrl_lock:
                    self.control_sock.sendall(info.encode("utf-8"))
                self._log("<<<", "211 Status")
            else:
                try:
                    target = safe_join(self.root_dir, self.cwd_virtual, arg)
                    if not os.path.exists(target):
                        self.send_reply(550, "Not found.")
                        return
                    st = os.stat(target)
                    kind = "directory" if os.path.isdir(target) else "file"
                    info = (
                        f"213-Status of {arg}:\r\n"
                        f" Type: {kind}\r\n"
                        f" Size: {st.st_size} bytes\r\n"
                        f" Modify: {mdtm_format(target)}\r\n"
                        f"213 End of status.\r\n"
                    )
                    with self._ctrl_lock:
                        self.control_sock.sendall(info.encode("utf-8"))
                except Exception as e:
                    self.send_reply(550, f"STAT failed: {e}")

        elif cmd == "TYPE":
            t = arg.upper().strip()
            if t in ("A", "I"):
                self.type_mode = t
                self.send_reply(200, f"Type set to {t}.")
            else:
                self.send_reply(504, "TYPE only supports A or I.")
        elif cmd == "MODE":
            m = arg.upper().strip()
            if m in ("S", ""):
                self.send_reply(200, "Mode set to S (Stream).")
            else:
                self.send_reply(504, "Only Stream mode (S) is implemented.")

        elif cmd == "PASV":
            if self.pasv_sock:
                try:
                    self.pasv_sock.close()
                except Exception:
                    pass
            self.pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.pasv_sock.bind(("0.0.0.0", 0))
            port = self.pasv_sock.getsockname()[1]
            self.data_mode = "passive"
            try:
                server_ip = self.control_sock.getsockname()[0]
                if server_ip.startswith("127.") or server_ip == "0.0.0.0":
                    server_ip = "127.0.0.1"
            except Exception:
                server_ip = "127.0.0.1"
            p1, p2 = port // 256, port % 256
            octets = server_ip.split(".") + [str(p1), str(p2)]
            self.send_reply(227, f"({','.join(octets)}).")

        elif cmd == "PORT":
            try:
                parts = arg.split(",")
                ip = ".".join(parts[:4])
                port = int(parts[4]) * 256 + int(parts[5])
                self.active_peer_addr = (ip, port)
                self.data_mode = "active"
                self.send_reply(200, "PORT command successful.")
            except Exception:
                self.send_reply(501, "Invalid PORT parameter.")

        elif cmd in ("LIST", "NLST", "STOR", "RETR", "APPE", "STOU"):
            self.handle_data_transfer(cmd, arg)

        elif cmd == "HELP":
            if arg:
                self.send_reply(214, f"Syntax: {arg}")
            else:
                help_text = (
                    "214-Commands recognized:\r\n"
                    " USER PASS QUIT NOOP PWD CWD CDUP MKD RMD\r\n"
                    " LIST NLST STAT SIZE MDTM TYPE MODE PORT PASV\r\n"
                    " RETR STOR STOU APPE DELE RNFR RNTO HASH ABOR HELP\r\n"
                    "214 HELP OK.\r\n"
                )
                with self._ctrl_lock:
                    self.control_sock.sendall(help_text.encode("utf-8"))
                self._log("<<<", "214 Help OK.")
        else:
            self.send_reply(502)

    @staticmethod
    def format_size(size: int) -> str:
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size < 1024:
                if unit == "B":
                    return f"{size} {unit}"
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} PB"

    def _prepare_udp(self):
        if self.data_mode == "passive":
            if not self.pasv_sock:
                self.send_reply(425, "Use PASV first.")
                return None, None
            sock = self.pasv_sock
            self.pasv_sock = None
            return sock, True
        if self.data_mode == "active":
            if not self.active_peer_addr:
                self.send_reply(425, "Use PORT first.")
                return None, None
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("0.0.0.0", 0))
            return sock, False
        self.send_reply(425, "Use PASV or PORT first.")
        return None, None

    def _poll_control_for_abor(self, abort_event: threading.Event, transfer_thread: threading.Thread):
        """While transfer runs, peek at control channel for ABOR."""
        abor_seen = False
        poll_buf = b""
        old_timeout = self.control_sock.gettimeout()
        try:
            while transfer_thread.is_alive():
                self.control_sock.settimeout(0.25)
                try:
                    chunk = self.control_sock.recv(4096)
                    if not chunk:
                        abort_event.set()
                        break
                    poll_buf += chunk
                    while b"\r\n" in poll_buf:
                        line, poll_buf = poll_buf.split(b"\r\n", 1)
                        cmd_str = line.decode("utf-8", errors="ignore").strip()
                        if not cmd_str:
                            continue
                        self._log(">>>", cmd_str)
                        cmd = cmd_str.split(" ", 1)[0].upper()
                        if cmd == "ABOR":
                            abort_event.set()
                            abor_seen = True
                            self._log("***", "ABOR received mid-transfer")
                        else:
                            self._pending_ctrl += (cmd_str + "\r\n").encode("utf-8")
                except socket.timeout:
                    pass
                except (ConnectionResetError, BrokenPipeError, OSError):
                    abort_event.set()
                    break
        finally:
            try:
                self.control_sock.settimeout(old_timeout)
            except Exception:
                pass
            if poll_buf:
                self._pending_ctrl += poll_buf
        return abor_seen

    def handle_data_transfer(self, cmd: str, arg: str):
        try:
            if cmd in ("LIST", "NLST"):
                d = safe_join(self.root_dir, self.cwd_virtual, arg if arg else "")
                if not os.path.isdir(d):
                    self.send_reply(550, "Directory not found.")
                    return
            elif cmd == "RETR":
                t = safe_join(self.root_dir, self.cwd_virtual, arg)
                if not os.path.isfile(t):
                    self.send_reply(550, "File not found.")
                    return
        except PermissionError:
            self.send_reply(550, "Access denied.")
            return
        except Exception as e:
            self.send_reply(550, f"Path error: {e}")
            return

        udp_sock, is_passive = self._prepare_udp()
        if udp_sock is None:
            return

        self.send_reply(150)
        self._log("***", f"Data transfer start: {cmd} {arg}")

        self.abort_event = threading.Event()
        abort_event = self.abort_event
        type_mode = self.type_mode
        error_holder = {"exc": None}
        stou_name = {"name": None}

        def worker():
            try:
                if is_passive:
                    peer = handshake_passive(udp_sock, timeout=10.0)
                else:
                    peer = handshake_active(udp_sock, self.active_peer_addr, retries=5)

                if cmd in ("LIST", "NLST"):
                    current = safe_join(self.root_dir, self.cwd_virtual, arg if arg else "")
                    entries = []
                    for name in sorted(os.listdir(current)):
                        full = os.path.join(current, name)
                        try:
                            st = os.stat(full)
                        except OSError:
                            continue
                        if os.path.isdir(full):
                            ftype, ch = "directory", "d"
                        elif os.path.islink(full):
                            ftype, ch = "link", "l"
                        else:
                            ftype, ch = "file", "-"
                        mode = st.st_mode
                        perm = (
                            ("r" if mode & 0o400 else "-")
                            + ("w" if mode & 0o200 else "-")
                            + ("x" if mode & 0o100 else "-")
                            + ("r" if mode & 0o040 else "-")
                            + ("w" if mode & 0o020 else "-")
                            + ("x" if mode & 0o010 else "-")
                            + ("r" if mode & 0o004 else "-")
                            + ("w" if mode & 0o002 else "-")
                            + ("x" if mode & 0o001 else "-")
                        )
                        if cmd == "NLST":
                            entries.append(name)
                        else:
                            entries.append(
                                f"{ftype:<10} {ch}{perm} {self.format_size(st.st_size):>10} {name}"
                            )
                    payload = "\r\n".join(entries).encode("utf-8")
                    SRSender(udp_sock, peer, max_window=16).send(payload, abort_event=abort_event)

                elif cmd == "RETR":
                    target = safe_join(self.root_dir, self.cwd_virtual, arg)
                    with open(target, "rb") as f:
                        file_bytes = f.read()
                    if type_mode == "A":
                        file_bytes = to_net_ascii(file_bytes)
                    SRSender(udp_sock, peer, max_window=16).send(file_bytes, abort_event=abort_event)

                elif cmd in ("STOR", "APPE", "STOU"):
                    receiver = SRReceiver(udp_sock, max_window=16)
                    received = receiver.recv(abort_event=abort_event)
                    if type_mode == "A":
                        received = from_net_ascii(received)

                    if cmd == "STOU":
                        base = arg if arg else "upload"
                        name = base
                        i = 1
                        while True:
                            target = safe_join(self.root_dir, self.cwd_virtual, name)
                            if not os.path.exists(target):
                                break
                            name = f"{base}.{i}"
                            i += 1
                        stou_name["name"] = name
                        with open(target, "wb") as f:
                            f.write(received)
                    else:
                        target = safe_join(self.root_dir, self.cwd_virtual, arg)
                        mode = "ab" if cmd == "APPE" else "wb"
                        parent = os.path.dirname(target)
                        if parent:
                            os.makedirs(parent, exist_ok=True)
                        with open(target, mode) as f:
                            f.write(received)

            except TransferAborted:
                error_holder["exc"] = "aborted"
            except HandshakeError as e:
                error_holder["exc"] = f"handshake: {e}"
            except Exception as e:
                error_holder["exc"] = str(e)
            finally:
                try:
                    udp_sock.close()
                except Exception:
                    pass

        t = threading.Thread(target=worker, daemon=True)
        self.transfer_thread = t
        t.start()

        abor_seen = self._poll_control_for_abor(abort_event, t)
        t.join(timeout=60.0)

        self.transfer_thread = None
        self.abort_event = None

        if error_holder["exc"] == "aborted" or abor_seen:
            # RFC 959: 426 then 226
            self.send_reply(426)
            if abor_seen:
                self.send_reply(226, "Abort successful.")
            self._log("***", f"Data transfer ABORTED: {cmd} {arg}")
        elif error_holder["exc"]:
            if "handshake" in str(error_holder["exc"]):
                self.send_reply(425, f"RDT Handshake failed: {error_holder['exc']}")
            else:
                self.send_reply(451, f"Transfer failed: {error_holder['exc']}")
        else:
            if cmd == "STOU" and stou_name["name"]:
                self.send_reply(226, f'"{stou_name["name"]}" stored uniquely.')
            else:
                self.send_reply(226)
            self._log("***", f"Data transfer done: {cmd} {arg}")