"""
Xử lý từng phiên làm việc riêng của Client trên 1 Thread
"""

import os
import time
import socket
import threading

import logging


from typing import Optional, Tuple

from common.rdt import handshake_passive, handshake_active
from common.ftp_codes import make_reply
from common.rdt import (
    SRSender, SRReceiver,
    handshake_active, handshake_passive,
    HandshakeError, TransferAborted
)
from common.utils import safe_join, to_virtual_path, file_hash, mdtm_format

USERS = {
    "admin": "123456",
    "user": "password",
    "anonymous": ""
}

class ClientSession: #lớp quản lý phiên kết nối - riêng biệt
    def __init__(self, control_sock: socket.socket, client_addr: Tuple[str, int], root_dir: str):
        self.control_sock = control_sock
        self.client_addr = client_addr
        self.root_dir = os.path.abspath(root_dir) #đường dẫn tuyệt đối
        self.cwd_virtual = "/"  #thư mục ảo của Client

        self.user: Optional[str] = None
        self.authenticated: bool = False

        self.data_mode: Optional[str] = None #"passive" hoặc "active"
        self.pasv_sock: Optional[socket.socket] = None #mở sẵn PASV
        self.active_peer_addr: Optional[Tuple[str, int]] = None #UDP Client ->PORT
        self.rnfr_path: Optional[str] = None #lưu đường dẫn cũ khi chạy lệnh đổi tên RNFR + RNTO

    def _log(self, direction: str, message: str):
        """
        direction: '>>>' = client gửi lên
                '<<<' = server trả về
                '***' = sự kiện hệ thống
        """
        addr = f"{self.client_addr[0]}:{self.client_addr[1]}"
        user = self.user if self.user else "-"
        print(f"  [{addr}] ({user:8}) {direction} {message}")

    def send_reply(self, code: int, extra: str = ""):
        """gửi mã phản hồi FTP qua TCP"""
        msg = make_reply(code, extra)
        self.control_sock.sendall(msg)
        #log
        text = msg.decode("utf-8", errors ="ignore").strip()
        self._log("<<<", text)

    def run(self):
        """ đọc lệnh từ TCP Control Channel"""
        self._log("***", "Session started")
        self.send_reply(220)
        buf = b"" #bộ nhớ đệm lưu dữ liệu TCP nhận !-> treo vô hạn

        while True:
            try: #TCP :Stream-based, cắt nhỏ dồn  !-> xử lý 1 dòng -> ngưng
                chunk = self.control_sock.recv(4096) #max 4096 bytes
                if not chunk:
                    break
                buf += chunk

                while b"\r\n" in buf: #tách câu lệnh
                    line, buf = buf.split(b"\r\n", 1) #lấy ra, dư thì giữ trong buf
                    cmd_str = line.decode("utf-8", errors = "ignore").strip()
                    if not cmd_str: 
                        continue

                    self._log(">>>", cmd_str)

                    parts = cmd_str.split(" ",1)
                    cmd = parts[0].upper()
                    arg = parts[1] if len(parts) > 1 else ""

                    self.dispatch_command(cmd, arg)
                    if cmd == "QUIT":
                        self._log("***", "Client quit")
                        return
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError) as e:
                self._log("***", "Client disconnected")
                break 
            except Exception as e: #bắt mọi ngoại lệ
                self._log("***", f"Error: {e}")
                break
        self.cleanup()
        self._log("***", "Session closed")

    def cleanup(self):
        """Dọn dẹp tài nguyên khi ngắt kết nối."""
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
        # 1. Authenticaton
        if cmd == "USER":
            self.user = arg
            self.send_reply(331)
            return
        elif cmd == "PASS":
            if self.user in USERS and USERS[self.user] == arg:
                self.authenticated = True
                self.send_reply(230)
            else:
                self.send_reply(530)
            return
        
        # Nếu chưa đăng nhập, từ chối các lệnh khác
        if not self.authenticated:
            self.send_reply(530)
            return

        # 2. Path & Navigation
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
                self.send_reply(250, "Directory successfully changed.")
            except PermissionError:
                self.send_reply(550, "Access denied.")

        elif cmd == "MKD":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                os.makedirs(target, exist_ok=True)
                self.send_reply(257, f'"{arg}" created.')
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
                self.send_reply(250, "File or directory removed.")
            except Exception as e:
                self.send_reply(550, f"Delete failed: {e}")

        elif cmd == "RNFR":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.exists(target):
                    self.rnfr_path = target
                    self.send_reply(350, "File exists, ready for destination name.")
                else:
                    self.send_reply(550, "File not found.")
            except PermissionError:
                self.send_reply(550, "Access denied.")

        elif cmd == "RNTO":
            if not self.rnfr_path:
                self.send_reply(503, "Bad sequence of commands (missing RNFR).")
                return
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                os.rename(self.rnfr_path, target)
                self.rnfr_path = None
                self.send_reply(250, "Rename successful.")
            except Exception:
                self.send_reply(550, "Rename failed.")

        # 3. File Metadata & Hash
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
                    # Format khớp chuẩn Client kỳ vọng
                    self.send_reply(200, f"SHA256 {h_val}")
                else:
                    self.send_reply(550, "File not found for hash.")
            except Exception:
                self.send_reply(550, "Error calculating hash.")

        elif cmd == "STAT":
            # Phản hồi thông tin trạng thái của Server và Session hiện tại
            if not arg:
                stat_info = (
                    f"211-FTP FTP Server Status:\r\n"
                    f" Connected to: {self.client_addr[0]}:{self.client_addr[1]}\r\n"
                    f" Logged in as: {self.user if self.authenticated else 'Not logged in'}\r\n"
                    f" TYPE: Binary, MODE: {self.data_mode or 'None'}\r\n"
                    f"211 End of status. \r\n"
                )
                self.control_sock.sendall(stat_info.encode("utf-8"))
            else:
                try:
                    target = safe_join(self.root_dir, self.cwd_virtual, arg)
                    if not os.path.exists(target):
                        slef.send_reply(550, "File or directory not found.")
                        return
                    st = os.stat(target)
                    is_dir = os.path.isdir(target)
                    size = st.st_size
                    mtime = mdtm_format(target)
                    kind = "directory" if is_dir else "file"
                    info = (
                        f"213-Status of {arg}: \r\n"
                        f" Type: {kind}\r\n"
                        f" Size: {size} bytes \r\n"
                        f" Modify: {mtime}\r\n"
                        f"213 End of Status. \r\n"
                    )
                    self.control_sock.sendall(info.encode("utf-8"))
                except PermissionError:
                    self.send_reply(550, "Access denied.")
                except Exception as e:
                    self.send_reply(550, f"STAT failed: {e}")
        # 4. Data Connection Management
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

            # Lấy IP mà client đang nhìn thấy server (tránh cứng 127.0.0.1)
            # Nếu chạy local thì vẫn là 127.0.0.1, còn remote thì lấy IP thật
            try:
                # Cách đơn giản: lấy IP của control socket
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

        elif cmd == "TYPE":
            self.send_reply(200, f"Type set to {arg}.")

        elif cmd == "NOOP":
            self.send_reply(200)

        # 5. Data Transfer Commands
        elif cmd in ("LIST", "NLST", "STOR", "RETR", "APPE", "STOU"):
            self.handle_data_transfer(cmd, arg)

        elif cmd == "HELP":
            if arg:
                self.send_reply(214, f"Syntax: {arg} (see project command table).")
            else:
                help_text = (
                    "214-The following commands are recognzied:\r\n"
                    " USER PASS QUIT NOOP PWD CWD CDUP MKD RMD\r\n"
                    " LIST NLST STAT SIZE MDTM TYPE MODE PORT PASV\r\n"
                    " RETR STOR STOU APPE DELE RNFR RNTO HASH ABOR HELP\r\n"
                    "214 HELP OK. \r\n"
                )
                self.control_sock.sendall(help_text.encode("utf-8"))
                self._log("<<<", "214 Help OK.")

        elif cmd == "ABOR":
            self.send_reply(226)

        elif cmd == "QUIT":
            self.send_reply(221)

        else:
            self.send_reply(502)

    # def _setup_rdt_channel() -> Tuple[socket.socket, Tuple[str, int]]:
    #     """Thiết lập kênh UDP và thực hiện RDT Handshake tương thích Client."""
    #     pass # Khai báo trợ giúp logic
    @staticmethod
    def format_size(size: int) -> str:
        """ Chuyển đơn vị"""
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size < 1024:
                if unit == "B":
                    return f"{size} {unit}"
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} PB"

    def handle_data_transfer(self, cmd: str, arg: str):
        udp_sock = None
        peer_addr = None

        # ---------- Kiểm tra file/dir TRƯỚC khi mở data channel / gửi 150 ----------
        # (chuẩn FTP: nếu không tồn tại thì trả 550 ngay, không gửi 150)
        try:
            if cmd in ("LIST", "NLST"):
                current_real_dir = safe_join(self.root_dir, self.cwd_virtual, arg if arg else "")
                if not os.path.isdir(current_real_dir):
                    self.send_reply(550, "Directory not found.")
                    return
            elif cmd == "RETR":
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if not os.path.isfile(target):
                    self.send_reply(550, "File not found.")
                    return
            elif cmd in ("STOR", "APPE", "STOU"):
                # STOR/APPE chỉ cần kiểm tra quyền ghi thư mục hiện tại
                # (file có thể chưa tồn tại)
                pass
        except PermissionError:
            self.send_reply(550, "Access denied.")
            return
        except Exception as e:
            self.send_reply(550, f"Path error: {e}")
            return

        # Check mode trước
        if self.data_mode == "passive":
            if not self.pasv_sock:
                self.send_reply(425, "Use PASV first.")
                return
            udp_sock = self.pasv_sock
            self.pasv_sock = None  # Lấy sock ra dùng và xoá tham chiếu ngay
        elif self.data_mode == "active":
            if not self.active_peer_addr:
                self.send_reply(425, "Use PORT first.")
                return
            try:
                udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_sock.bind(("0.0.0.0", 0))
            except Exception as e:
                self.send_reply(425, f"Cannot create UDP socket: {e}")
                return
        else:
            self.send_reply(425, "Use PASV or PORT first.")
            return

        # Phản hồi 150 chấp nhận kết nối Data
        self.send_reply(150)
        self._log("***", f"Data transfer start: {cmd} {arg}")

        # Bắt đầu Handshake RDT
        try:
            if self.data_mode == "passive":
                peer_addr = handshake_passive(udp_sock, timeout=10.0)
            else:
                peer_addr = handshake_active(udp_sock, self.active_peer_addr, retries=5)
        except Exception as e:
            print(f"[{self.client_addr}] Handshake failed: {e}")
            self.send_reply(425, f"RDT Handshake failed: {e}")
            if udp_sock:
                udp_sock.close()
            return

        # Truyền dữ liệu
        try:
            if cmd in ("LIST", "NLST"):
                current_real_dir = safe_join(self.root_dir, self.cwd_virtual, arg if arg else "")
                entries = []
                try:
                    for name in sorted(os.listdir(current_real_dir)):
                        full_path = os.path.join(current_real_dir, name)

                        try:
                            st = os.stat(full_path)
                        except OSError:
                            continue
                        if os.path.isdir(full_path):
                            file_type = "directory"
                            type_char = "d"
                        elif os.path.islink(full_path):
                            file_type = "link"
                            type_char = "l"
                        else:
                            file_type = "file"
                            type_char = "-"

                        mode = st.st_mode
                        perm = (
                            ("r" if mode & 0o400 else "-") +
                            ("w" if mode & 0o200 else "-") +
                            ("x" if mode & 0o100 else "-") +
                            ("r" if mode & 0o040 else "-") +
                            ("w" if mode & 0o020 else "-") +
                            ("x" if mode & 0o010 else "-") +
                            ("r" if mode & 0o004 else "-") +
                            ("w" if mode & 0o002 else "-") +
                            ("x" if mode & 0o001 else "-")
                        )
                        permissions = type_char + perm
                        size = st.st_size

                        if cmd == "NLST":
                            entries.append(name)
                        else:
                            size_str = self.format_size(size)
                            line = f"{file_type:<10} {permissions} {size_str:>10} {name}"
                            entries.append(line)

                except Exception as e:
                    self.send_reply(451, f"Failed to list directory: {e}")
                    return

                payload = "\r\n".join(entries).encode("utf-8")
                sender = SRSender(udp_sock, peer_addr, max_window=16)
                sender.send(payload)
                self.send_reply(226)
                self._log("***", f"Data transfer done: {cmd} {arg}")

            elif cmd == "RETR":
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                with open(target, "rb") as f:
                    file_bytes = f.read()

                sender = SRSender(udp_sock, peer_addr, max_window=16)
                sender.send(file_bytes)
                self.send_reply(226)

            elif cmd in ("STOR", "APPE"):
                receiver = SRReceiver(udp_sock, max_window=16)
                received_bytes = receiver.recv()

                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                mode = "ab" if cmd == "APPE" else "wb"
                with open(target, mode) as f:
                    f.write(received_bytes)

                self.send_reply(226)

            elif cmd == "STOU":
                # Store Unique: server tự sinh tên file duy nhất
                receiver = SRReceiver(udp_sock, max_window=16)
                received_bytes = receiver.recv()
                base = arg if arg else "upload"
                name = base
                i = 1
                while True:
                    target = safe_join(self.root_dir, self.cwd_virtual, name)
                    if not os.path.exists(target):
                        break
                    name = f"{base}.{i}"
                    i += 1
                with open(target, "wb") as f:
                    f.write(received_bytes)
                self.send_reply(226, f'"{name}" stored uniquely.')

        except TransferAborted:
            self.send_reply(426, "Transfer aborted.")
        except Exception as e:
            print(f"[{self.client_addr}] Transfer error: {e}")
            self.send_reply(451, f"Transfer failed: {e}")
        finally:
            if udp_sock:
                try:
                    udp_sock.close()
                except Exception:
                    pass