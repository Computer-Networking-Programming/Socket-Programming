"""
Xử lý từng phiên làm việc riêng của Client trên 1 Thread
"""

import os
import socket
import threading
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

    def send_reply(self, code: int, extra: str = ""):
        """gửi mã phản hồi FTP qua TCP"""
        msg = make_reply(code, extra)
        self.control_sock.sendall(msg)

    def run(self):
        """ đọc lệnh từ TCP Control Channel"""
        self.send_reply(220, "CloudVault FPT Server Ready.")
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

                    parts = cmd_str.split("",1)
                    cmd = parts[0].upper()
                    arg = parts[1] if len(parts) > 1 else ""

                    self.dispatch_command(cmd, arg)
                    if cmd == "QUIT":
                        return
            except Exception as e: #bắt mọi ngoại lệ
                print(f"[           ] Exception in session:   ")
                break
        self.cleanup()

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
            self.send_reply(331, f"User name {arg} okay, need password.")
            return
        elif cmd == "PASS":
            if self.user in USERS and USERS[self.user] == arg:
                self.authenticated = True
                self.send_reply(230, "User logged in, proceed.")
            else:
                self.send_reply(530, "Not logged in.")
            return
        
        # Nếu chưa đăng nhập, từ chối các lệnh khác
        if not self.authenticated:
            self.send_reply(530, "Please login with USER and PASS.")
            return

        # 2. Path & Navigation
        if cmd == "PWD":
            self.send_reply(257, f'"{self.cwd_virtual}" is current directory.')
        elif cmd == "CWD":
            try:
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if os.path.isdir(target):
                    self.cwd_virtual = to_virtual_path(self.root_dir, target)
                    self.send_reply(250, "Directory successfully changed.")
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

        # 4. Data Connection Management
        elif cmd == "PASV":
            if self.pasv_sock:
                self.pasv_sock.close()
            
            self.pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.pasv_sock.bind(("0.0.0.0", 0))
            port = self.pasv_sock.getsockname()[1]
            self.data_mode = "passive"

            # Trả về mã PASV 227 dạng IP,p1,p2
            p1, p2 = port // 256, port % 256
            self.send_reply(227, f"Entering Passive Mode (127,0,0,1,{p1},{p2}).")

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
            self.send_reply(200, "OK")

        # 5. Data Transfer Commands
        elif cmd in ("LIST", "NLST", "STOR", "RETR"):
            self.handle_data_transfer(cmd, arg)

        elif cmd == "QUIT":
            self.send_reply(221, "Goodbye.")

        else:
            self.send_reply(502, "Command not implemented.")

    def _setup_rdt_channel() -> Tuple[socket.socket, Tuple[str, int]]:
        """Thiết lập kênh UDP và thực hiện RDT Handshake tương thích Client."""
        pass # Khai báo trợ giúp logic

    def handle_data_transfer(self, cmd: str, arg: str):
        udp_sock = None
        peer_addr = None

        try:
            # Bắt đầu Handshake RDT theo chế độ PASV hoặc PORT
            if self.data_mode == "passive":
                if not self.pasv_sock:
                    self.send_reply(425, "Use PASV first.")
                    return
                udp_sock = self.pasv_sock
                # Client đóng vai trò Active side (gửi SYN), Server chờ SYN bằng handshake_passive
                peer_addr = handshake_passive(udp_sock, timeout=10.0)
                self.pasv_sock = None # Đã sử dụng xong socket pasv
            elif self.data_mode == "active":
                if not self.active_peer_addr:
                    self.send_reply(425, "Use PORT first.")
                    return
                udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_sock.bind(("0.0.0.0", 0))
                # Server đóng vai trò Active side (chủ động gửi SYN tới PORT client khai báo)
                peer_addr = handshake_active(udp_sock, self.active_peer_addr, retries=5)
            else:
                self.send_reply(425, "Use PASV or PORT first.")
                return

        except HandshakeError as e:
            self.send_reply(425, f"RDT Handshake failed: {e}")
            if udp_sock and self.data_mode == "active":
                udp_sock.close()
            return

        # Phản hồi 150 chấp nhận kết nối Data
        self.send_reply(150, "File status okay; about to open data connection.")

        try:
            if cmd in ("LIST", "NLST"):
                current_real_dir = safe_join(self.root_dir, self.cwd_virtual, "")
                entries = os.listdir(current_real_dir)
                payload = "\r\n".join(entries).encode("utf-8")
                
                sender = SRSender(udp_sock, peer_addr, max_window=16)
                sender.send(payload)
                self.send_reply(226, "Directory send OK.")

            elif cmd == "RETR":
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                if not os.path.isfile(target):
                    self.send_reply(550, "File not found.")
                    return
                
                with open(target, "rb") as f:
                    file_bytes = f.read()
                
                sender = SRSender(udp_sock, peer_addr, max_window=16)
                sender.send(file_bytes)
                self.send_reply(226, "Transfer complete.")

            elif cmd == "STOR":
                receiver = SRReceiver(udp_sock, max_window=16)
                received_bytes = receiver.recv()
                
                target = safe_join(self.root_dir, self.cwd_virtual, arg)
                with open(target, "wb") as f:
                    f.write(received_bytes)
                
                self.send_reply(226, "Transfer complete.")

        except TransferAborted:
            self.send_reply(426, "Transfer aborted.")
        except Exception as e:
            print(f"[{self.client_addr}] Transfer error: {e}")
            self.send_reply(451, f"Transfer failed: {e}")
        finally:
            if udp_sock:
                udp_sock.close()