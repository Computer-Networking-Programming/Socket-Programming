"""
server/session.py
Xử lý phiên FTP cho từng client (một thread/client).

[THAY ĐỔI so với bản gốc]
  - Tách _build_list_payload()   → method riêng (thay vì code lồng trong worker)
  - Tách _generate_stou_name()   → method riêng
  - Tách _prepare_upload_path()  → method riêng
  - worker() trong handle_data_transfer() gọi các method trên → dễ test
  - Thêm lệnh SYST (trả về "215 UNIX Type: L8")
  - Sửa lỗi: STOU với arg rỗng dùng tên "upload" thay vì crash
  - [GIỮ NGUYÊN] toàn bộ ABOR poll loop, handshake, SR sender/receiver
"""
import os
import socket
import threading
import time
from typing import Optional, Tuple

from common.rdt import (
    SRSender, SRReceiver,
    handshake_active, handshake_passive,
    HandshakeError, TransferAborted,
)
from common.ftp_codes import make_reply
from common.utils import (
    safe_join, to_virtual_path,
    file_hash, mdtm_format,
    to_net_ascii, from_net_ascii,
)

# Người dùng hợp lệ (nên chuyển sang file config / DB trong production)
USERS = {
    "admin":     "123456",
    "user":      "password",
    "anonymous": "",
}

# ── Active session registry (thread-safe) ─────────────────────────────────────
_sessions_lock = threading.Lock()
_active_sessions: dict = {}   # key = (ip, port) → info dict


def _register_session(addr, session):
    with _sessions_lock:
        _active_sessions[addr] = {
            "session": session,
            "connected_at": time.time(),
        }
    _print_session_table()


def _unregister_session(addr):
    with _sessions_lock:
        _active_sessions.pop(addr, None)
    _print_session_table()


def _print_session_table():
    with _sessions_lock:
        items = list(_active_sessions.items())

    print()
    print("=" * 72)
    print("  ACTIVE SESSION TABLE")
    print("=" * 72)
    print(f"  {'#':<3} {'Client':<22} {'User':<10} {'CWD':<16} {'Mode':<9} {'Status'}")
    print("-" * 72)

    if not items:
        print("  (no active sessions)")
    else:
        for i, (addr, info) in enumerate(items, 1):
            s = info["session"]
            client = f"{addr[0]}:{addr[1]}"
            user   = s.user or "-"
            cwd    = s.cwd_virtual or "/"
            mode   = s.data_mode or "-"
            if s.transfer_thread and s.transfer_thread.is_alive():
                status = "Transferring"
            elif s.authenticated:
                status = "Idle"
            else:
                status = "Authenticating"
            print(f"  {i:<3} {client:<22} {user:<10} {cwd:<16} {mode:<9} {status}")

    print("=" * 72)
    print(f"  Total: {len(items)} session(s)")
    print()


class ClientSession:
    """Quản lý một kết nối FTP từ accept() đến disconnect."""

    def __init__(self, control_sock: socket.socket,
                 client_addr: Tuple[str, int], root_dir: str):
        self.control_sock  = control_sock
        self.client_addr   = client_addr
        self.root_dir      = os.path.abspath(root_dir)
        self.cwd_virtual   = "/"

        self.user:          Optional[str]              = None
        self.authenticated: bool                       = False

        self.data_mode:     Optional[str]              = None   # "passive" | "active"
        self.pasv_sock:     Optional[socket.socket]    = None
        self.active_peer:   Optional[Tuple[str, int]]  = None

        self.type_mode:     str                        = "I"    # "I" | "A"
        self.rnfr_path:     Optional[str]              = None

        self.abort_event:   Optional[threading.Event]  = None
        self.transfer_thread: Optional[threading.Thread] = None
        self._ctrl_lock     = threading.Lock()
        self._pending_ctrl  = b""

    # ── Logging ───────────────────────────────────────────────────────────────
    def _log(self, direction: str, message: str):
        addr = f"{self.client_addr[0]}:{self.client_addr[1]}"
        user = self.user or "-"
        print(f"  [{addr}] ({user:8}) {direction} {message}")

    # ── Control channel reply ─────────────────────────────────────────────────
    def send_reply(self, code: int, extra: str = ""):
        msg = make_reply(code, extra)
        with self._ctrl_lock:
            self.control_sock.sendall(msg)
        self._log("<<<", msg.decode("utf-8", errors="ignore").strip())

    def send_raw(self, data: bytes):
        """Gửi dữ liệu thô (dùng cho multiline reply)."""
        with self._ctrl_lock:
            self.control_sock.sendall(data)

    # ── Session lifecycle ─────────────────────────────────────────────────────
    def run(self):
        self._log("***", "Session started")
        _register_session(self.client_addr, self)
        self.send_reply(220)
        buf = b""

        while True:
            try:
                if self._pending_ctrl:
                    buf += self._pending_ctrl
                    self._pending_ctrl = b""

                self.control_sock.settimeout(None)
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
                    cmd   = parts[0].upper()
                    arg   = parts[1] if len(parts) > 1 else ""
                    self.dispatch(cmd, arg)
                    if cmd == "QUIT":
                        self._log("***", "Client quit")
                        self._cleanup()
                        return
            except socket.timeout:
                # Idle timeout → giữ session, không ngắt
                continue
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                self._log("***", "Client disconnected")
                break
            except OSError as exc:
                # Chỉ lỗi socket thật sự
                self._log("***", f"Socket error: {exc}")
                break
            except Exception as exc:
                self._log("***", f"Error: {exc}")
                break

        self._cleanup()
        self._log("***", "Session closed")

    def _cleanup(self):
        if self.abort_event:
            self.abort_event.set()
        if self.pasv_sock:
            try: self.pasv_sock.close()
            except Exception: pass
            self.pasv_sock = None
        try: self.control_sock.close()
        except Exception: pass
        _unregister_session(self.client_addr)

    # ── Command dispatcher ────────────────────────────────────────────────────
    def dispatch(self, cmd: str, arg: str):  # noqa: C901
        # ── Lệnh không cần auth ──────────────────────────────────────────
        if cmd == "USER":
            self.user = arg.strip()
            self.authenticated = False      
            self.rnfr_path = None
            self.send_reply(331)
            _print_session_table()
            return
        if cmd == "PASS":
            if self.user in USERS and USERS[self.user] == arg:
                self.authenticated = True
                self.send_reply(230)
            else:
                self.authenticated = False
                self.send_reply(530)
            _print_session_table()
            return
        if cmd == "QUIT":
            self.send_reply(221)
            return
        if cmd == "NOOP":
            self.send_reply(200)
            return
        if cmd == "ABOR":
            if self.abort_event:
                self.abort_event.set()
                self.send_reply(226, "Abort processed.")
            else:
                self.send_reply(225, "No transfer in progress.")
            return

        if not self.authenticated:
            self.send_reply(530)
            return

        # ── Lệnh cần auth ────────────────────────────────────────────────
        if cmd == "SYST":
            self.send_reply(215, "UNIX Type: L8")  # [THÊM MỚI]
        elif cmd == "PWD":
            try:
                self.send_reply(257, f'"{self.cwd_virtual}" is current directory.')
            except PermissionError:
                self.send_reply(550, "Failed to get current directory.")
        elif cmd == "CWD":
            self._cmd_cwd(arg)
        elif cmd == "CDUP":
            self._cmd_cdup()
        elif cmd == "MKD":
            self._cmd_mkd(arg)
        elif cmd == "RMD":
            self._cmd_rmd(arg)
        elif cmd == "DELE":
            self._cmd_dele(arg)
        elif cmd == "RNFR":
            self._cmd_rnfr(arg)
        elif cmd == "RNTO":
            self._cmd_rnto(arg)
        elif cmd == "SIZE":
            self._cmd_size(arg)
        elif cmd == "MDTM":
            self._cmd_mdtm(arg)
        elif cmd == "HASH":
            self._cmd_hash(arg)
        elif cmd == "STAT":
            self._cmd_stat(arg)
        elif cmd == "TYPE":
            self._cmd_type(arg)
        elif cmd == "MODE":
            m = arg.upper().strip()
            if m == "S" or m == "":
                self.send_reply(200, "MODE S (Stream) selected.")
            else:
                self.send_reply(504, "MODE B/C are not supported; RDT uses stream mode.")
        elif cmd == "PASV":
            self._cmd_pasv()
        elif cmd == "PORT":
            self._cmd_port(arg)
        elif cmd in ("LIST", "NLST", "STOR", "RETR", "APPE", "STOU"):
            self.handle_data_transfer(cmd, arg)
        elif cmd == "HELP":
            self._cmd_help(arg)
        else:
            self.send_reply(502)

    # ── File system commands ──────────────────────────────────────────────────
    def _cmd_cwd(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if os.path.isdir(target):
                self.cwd_virtual = to_virtual_path(self.root_dir, target)
                self.send_reply(250)
            else:
                self.send_reply(550, "No such directory.")
        except PermissionError:
            self.send_reply(550, "Access denied.")

    def _cmd_cdup(self):
        try:
            target           = safe_join(self.root_dir, self.cwd_virtual, "..")
            self.cwd_virtual = to_virtual_path(self.root_dir, target)
            self.send_reply(250)
        except PermissionError:
            self.send_reply(550, "Access denied.")

    def _cmd_mkd(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            os.makedirs(target, exist_ok=True)
            self.send_reply(257, f'"{to_virtual_path(self.root_dir, target)}" created.')
        except Exception:
            self.send_reply(550, "Create directory failed.")

    def _cmd_rmd(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if not os.path.isdir(target):
                self.send_reply(550, "Directory not found.")
                return
            if os.listdir(target):
                self.send_reply(550, "Directory not empty.")
                return
            os.rmdir(target)
            self.send_reply(250)
        except PermissionError:
            self.send_reply(550, "Access denied.")
        except OSError as exc:
            self.send_reply(550, f"RMD failed: {exc}")

    def _cmd_dele(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if not os.path.isfile(target):
                self.send_reply(550, "File not found.")
                return
            os.remove(target)
            self.send_reply(250)
        except PermissionError:
            self.send_reply(550, "Access denied.")
        except OSError as exc:
            self.send_reply(550, f"DELE failed: {exc}")

    def _cmd_rnfr(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if os.path.exists(target):
                self.rnfr_path = target
                self.send_reply(350)
            else:
                self.send_reply(550, "File not found.")
        except PermissionError:
            self.send_reply(550, "Access denied.")

    def _cmd_rnto(self, arg: str):
        if not self.rnfr_path:
            self.send_reply(503, "Bad sequence (missing RNFR).")
            return
        old_path = self.rnfr_path
        self.rnfr_path = None          # ← reset ngay
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if os.path.exists(target):
                self.send_reply(550, "Target already exists.")
                return
            os.rename(old_path, target)
            self.send_reply(250)
        except Exception as exc:
            self.send_reply(550, f"Rename failed: {exc}")

    def _cmd_size(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if os.path.isfile(target):
                self.send_reply(213, str(os.path.getsize(target)))
            else:
                self.send_reply(550, "Could not get file size.")
        except Exception:
            self.send_reply(550, "Error.")

    def _cmd_mdtm(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if os.path.isfile(target):
                self.send_reply(213, mdtm_format(target))
            else:
                self.send_reply(550, "File not found.")
        except Exception:
            self.send_reply(550, "Error.")

    def _cmd_hash(self, arg: str):
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if os.path.isfile(target):
                self.send_reply(213, f"SHA256 {file_hash(target, algo='sha256')}")
            else:
                self.send_reply(550, "File not found.")
        except Exception:
            self.send_reply(550, "Error calculating hash.")

    def _cmd_stat(self, arg: str):
        if not arg:
            data = (
                f"211-Hybrid FTP Server Status:\r\n"
                f" Connected from: {self.client_addr[0]}:{self.client_addr[1]}\r\n"
                f" Logged in as: {self.user}\r\n"
                f" TYPE: {self.type_mode}, DATA-MODE: {self.data_mode or 'None'}\r\n"
                f"211 End of status.\r\n"
            )
            self.send_raw(data.encode("utf-8"))
            self._log("<<<", "211 Status")
            return
        try:
            target = safe_join(self.root_dir, self.cwd_virtual, arg)
            if not os.path.exists(target):
                self.send_reply(550, "Not found.")
                return
            st   = os.stat(target)
            kind = "directory" if os.path.isdir(target) else "file"
            data = (
                f"213-Status of {arg}:\r\n"
                f" Type: {kind}\r\n"
                f" Size: {st.st_size} bytes\r\n"
                f" Modify: {mdtm_format(target)}\r\n"
                f"213 End of status.\r\n"
            )
            self.send_raw(data.encode("utf-8"))
        except Exception as exc:
            self.send_reply(550, f"STAT failed: {exc}")

    def _cmd_type(self, arg: str):
        t = arg.upper().strip()
        if t in ("A", "I"):
            self.type_mode = t
            self.send_reply(200, f"Type set to {t}.")
        else:
            self.send_reply(504, "TYPE only supports A or I.")

    def _cmd_pasv(self):
        if self.pasv_sock:
            try: self.pasv_sock.close()
            except Exception: pass
        self.pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.pasv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.pasv_sock.bind(("0.0.0.0", 0))
        port = self.pasv_sock.getsockname()[1]
        self.data_mode = "passive"
        self.active_peer = None
        _print_session_table()
        try:
            server_ip = self.control_sock.getsockname()[0]
            if server_ip in ("0.0.0.0", "") or server_ip.startswith("127."):
                server_ip = "127.0.0.1"
        except Exception:
            server_ip = "127.0.0.1"
        p1, p2 = port // 256, port % 256
        octets = server_ip.split(".") + [str(p1), str(p2)]
        self.send_reply(227, f"({','.join(octets)}).")

    def _cmd_port(self, arg: str):
        """
        FTP PORT command.
        Syntax: PORT h1,h2,h3,h4,p1,p2
        """
        try:
            if not arg or not arg.strip():
                self.send_reply(501, "Syntax: PORT h1,h2,h3,h4,p1,p2")
                return

            parts = [p.strip() for p in arg.split(",")]
            if len(parts) != 6:
                self.send_reply(501, "Invalid PORT parameter.")
                return

            try:
                values = [int(p) for p in parts]
            except ValueError:
                self.send_reply(501, "Invalid PORT parameter.")
                return

            if any(v < 0 or v > 255 for v in values):
                self.send_reply(501, "Invalid PORT parameter.")
                return

            h1, h2, h3, h4, p1, p2 = values
            ip = f"{h1}.{h2}.{h3}.{h4}"
            port = p1 * 256 + p2

            if not (1 <= port <= 65535):
                self.send_reply(501, "Invalid PORT number.")
                return

            # Đóng PASV cũ nếu có
            if self.pasv_sock:
                try:
                    self.pasv_sock.close()
                except Exception:
                    pass
                self.pasv_sock = None

            self.active_peer = (ip, port)
            self.data_mode = "active"
            _print_session_table()
            self.send_reply(
                200,
                f"PORT command successful. Data endpoint {ip}:{port}"
            )

        except Exception as exc:
            self._log("***", f"PORT handling error: {exc}")
            try:
                self.send_reply(501, "Invalid PORT parameter.")
            except Exception:
                pass

    def _cmd_help(self, arg: str):
        if arg:
            self.send_reply(214, f"Syntax: {arg}")
            return
        data = (
            "214-Commands recognized:\r\n"
            " USER PASS QUIT NOOP SYST PWD CWD CDUP MKD RMD\r\n"
            " LIST NLST STAT SIZE MDTM TYPE MODE PORT PASV\r\n"
            " RETR STOR STOU APPE DELE RNFR RNTO HASH ABOR HELP\r\n"
            "214 HELP OK.\r\n"
        )
        self.send_raw(data.encode("utf-8"))
        self._log("<<<", "214 Help OK.")

    # ── Data transfer helpers ─────────────────────────────────────────────────
    @staticmethod
    def _format_size(size: int) -> str:
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024:
                return f"{size} {unit}" if unit == "B" else f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} PB"

    def _prepare_udp(self) -> Tuple[Optional[socket.socket], Optional[bool]]:
        """
        Lấy UDP socket cho data transfer.

        Returns (udp_sock, is_passive) hoặc (None, None) nếu lỗi.
        """
        if self.data_mode == "passive":
            if not self.pasv_sock:
                self.send_reply(425, "Use PASV first.")
                return None, None
            sock           = self.pasv_sock
            self.pasv_sock = None
            return sock, True
        if self.data_mode == "active":
            if not self.active_peer:
                self.send_reply(425, "Use PORT first.")
                return None, None
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR,1) # giúp socket lifecycle ổn định
            sock.bind(("0.0.0.0", 0))
            return sock, False
        self.send_reply(425, "Use PASV or PORT first.")
        return None, None

    def _build_list_payload(self, cmd: str, arg: str) -> bytes:
        """
        [THAY ĐỔI] Tách ra method riêng thay vì code lồng trong worker().
        Tạo payload LIST hoặc NLST cho thư mục hiện tại.
        """
        current = safe_join(self.root_dir, self.cwd_virtual, arg or "")
        lines   = []
        for name in sorted(os.listdir(current)):
            full = os.path.join(current, name)
            try:
                st = os.stat(full)
            except OSError:
                continue
            if cmd == "NLST":
                lines.append(name)
                continue
            if os.path.isdir(full):
                ftype, ch = "directory", "d"
            elif os.path.islink(full):
                ftype, ch = "link",      "l"
            else:
                ftype, ch = "file",      "-"
            mode = st.st_mode
            perm = "".join([
                "r" if mode & 0o400 else "-", "w" if mode & 0o200 else "-",
                "x" if mode & 0o100 else "-", "r" if mode & 0o040 else "-",
                "w" if mode & 0o020 else "-", "x" if mode & 0o010 else "-",
                "r" if mode & 0o004 else "-", "w" if mode & 0o002 else "-",
                "x" if mode & 0o001 else "-",
            ])
            lines.append(f"{ftype:<10} {ch}{perm} {self._format_size(st.st_size):>10} {name}")
        return "\r\n".join(lines).encode("utf-8")

    def _generate_stou_name(self, base: str) -> Tuple[str, str]:
        """
        [THAY ĐỔI] Tách ra method riêng.
        Tạo tên file unique cho STOU (base, base.1, base.2, …).
        Trả về (unique_name, absolute_path).
        """
        base = base or "upload"
        name = base
        i    = 1
        while True:
            path = safe_join(self.root_dir, self.cwd_virtual, name)
            if not os.path.exists(path):
                return name, path
            name = f"{base}.{i}"
            i   += 1

    def _poll_control_for_abor(self, abort_event: threading.Event,
                                transfer_thread: threading.Thread) -> bool:
        """
        Poll control socket trong khi transfer thread đang chạy.
        Trả về True nếu ABOR được nhận.
        [GIỮ NGUYÊN] logic gốc.
        """
        abor_seen = False
        poll_buf  = b""
        #old_to    = self.control_sock.gettimeout()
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
                        ln, poll_buf = poll_buf.split(b"\r\n", 1)
                        cmd_str = ln.decode("utf-8", errors="ignore").strip()
                        if not cmd_str:
                            continue
                        self._log(">>>", cmd_str)
                        if cmd_str.split(" ", 1)[0].upper() == "ABOR":
                            abort_event.set()
                            abor_seen = True
                            self._log("***", "ABOR received mid-transfer")
                        else:
                            self._pending_ctrl += (cmd_str + "\r\n").encode("utf-8")
                except socket.timeout:
                    pass
                except (ConnectionResetError, BrokenPipeError):
                    abort_event.set()
                    break
                except OSError:
                    abort_event.set()
                    break
        finally:
            try: self.control_sock.settimeout(None)
            except Exception: pass
            if poll_buf:
                self._pending_ctrl += poll_buf
        return abor_seen

    # ── Main data transfer handler ────────────────────────────────────────────
    def handle_data_transfer(self, cmd: str, arg: str):
        """Điều phối transfer: validate → open UDP → 150 → worker thread → kết quả."""
        # Pre-validate
        try:
            if cmd in ("LIST", "NLST"):
                d = safe_join(self.root_dir, self.cwd_virtual, arg or "")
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
        except Exception as exc:
            self.send_reply(550, f"Path error: {exc}")
            return

        udp_sock, is_passive = self._prepare_udp()
        if udp_sock is None:
            return

        self.send_reply(150)
        self._log("***", f"Data transfer start: {cmd} {arg}")
        _print_session_table()
        abort_event   = threading.Event()
        self.abort_event = abort_event
        type_mode     = self.type_mode
        error_holder  = {"exc": None}
        stou_name     = {"name": None}

        def worker():
            try:
                peer = (handshake_passive(udp_sock, timeout=10.0)
                        if is_passive
                        else handshake_active(udp_sock, self.active_peer, retries=5))

                if cmd in ("LIST", "NLST"):
                    payload = self._build_list_payload(cmd, arg)
                    SRSender(udp_sock, peer, max_window=16).send(
                        payload, abort_event=abort_event)

                elif cmd == "RETR":
                    target     = safe_join(self.root_dir, self.cwd_virtual, arg)
                    file_bytes = open(target, "rb").read()
                    if type_mode == "A":
                        file_bytes = to_net_ascii(file_bytes)
                    SRSender(udp_sock, peer, max_window=16).send(
                        file_bytes, abort_event=abort_event)

                elif cmd in ("STOR", "APPE", "STOU"):
                    received = SRReceiver(udp_sock, max_window=16).recv(
                        abort_event=abort_event)
                    if type_mode == "A":
                        received = from_net_ascii(received)

                    if cmd == "STOU":
                        uname, target  = self._generate_stou_name(arg)
                        stou_name["name"] = uname
                    else:
                        target = safe_join(self.root_dir, self.cwd_virtual, arg)
                        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)

                    mode = "ab" if cmd == "APPE" else "wb"
                    with open(target, mode) as f:
                        f.write(received)

            except TransferAborted:
                error_holder["exc"] = "aborted"
            except HandshakeError as exc:
                error_holder["exc"] = f"handshake: {exc}"
            except Exception as exc:
                error_holder["exc"] = str(exc)
            finally:
                try: udp_sock.close()
                except Exception: pass

        t                   = threading.Thread(target=worker, daemon=True)
        self.transfer_thread = t
        t.start()

        abor_seen = self._poll_control_for_abor(abort_event, t)
        t.join(timeout=60.0)

        self.transfer_thread = None
        self.abort_event     = None

        if error_holder["exc"] == "aborted" or abor_seen:
            self.send_reply(426)
            if abor_seen:
                self.send_reply(226, "Abort successful.")
            self._log("***", f"Transfer ABORTED: {cmd} {arg}")
        elif error_holder["exc"]:
            exc_str = str(error_holder["exc"])
            if "handshake" in exc_str:
                self.send_reply(425, f"RDT Handshake failed: {exc_str}")
            else:
                self.send_reply(451, f"Transfer failed: {exc_str}")
        else:
            if cmd == "STOU" and stou_name["name"]:
                self.send_reply(226, f'"{stou_name["name"]}" stored uniquely.')
            else:
                self.send_reply(226)
            self._log("***", f"Transfer done: {cmd} {arg}")
        _print_session_table()   # ← Status về Idle
