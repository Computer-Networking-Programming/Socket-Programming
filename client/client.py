#!/usr/bin/env python3
"""
client/client.py
FTP Hybrid FTP Client

Kien truc:
- Control channel: TCP  (gui lenh, nhan reply)
- Data channel   : UDP + Selective Repeat RDT (truyen file tin cay)
- Ho tro Active / Passive mode
- Ho tro Binary + ASCII
- Tu dong kiem tra toan ven bang SHA-256 sau put/get
"""

import hashlib          # Dung de tinh ma bam SHA-256 kiem tra toan ven file
import os               # Thao tac duong dan file, kiem tra file co ton tai khong
import socket           # Tao socket TCP (control) va UDP (data)
import sys              # Dung sys.stdout de in progress bar, sys.argv de lay tham so
from typing import Optional, Tuple  # Goitype hint cho de doc code

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    class Fore:
        GREEN = RED = YELLOW = CYAN = MAGENTA = BLUE = WHITE = RESET = ""
    class Style:
        BRIGHT = RESET_ALL = ""
# ------------------------------------------------------------------ #
# Sua duong dan import de Python tim thay thu muc common/
# ------------------------------------------------------------------ #
# __file__ la duong dan day du cua file client.py dang chay
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))   # .../client
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)                # .../Socket-Programming

# Them thu muc goc vao sys.path de import duoc "common.rdt"
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Import cac thanh phan RDT tu file common/rdt.py
# SRSender          : gui file tin cay (Selective Repeat + AIMD)
# SRReceiver        : nhan file tin cay, sap xep dung thu tu
# handshake_active  : bat tay khi minh la ben gui SYN truoc
# handshake_passive : bat tay khi minh la ben cho SYN
# HandshakeError    : loi khi bat tay that bai
# TransferAborted   : loi khi truyen file bi huy / timeout
from common.rdt import (
    SRSender, SRReceiver,
    handshake_active, handshake_passive,
    HandshakeError, TransferAborted
)

# ------------------------------------------------------------------ #
# Progress bar
# ------------------------------------------------------------------ #
# Tu dien toan cuc luu % cua lan in gan nhat theo tung label.
# Muc dich: tranh in di in lai cung mot so % len man hinh.

_last_progress = {}

def _print_progress(done: int, total: int, label: str = "progress"):
    """
    In 1 dòng progress, ghi đè tại chỗ (\r).
    Chỉ in lại khi % thay đổi.
    """
    if total is None or total <= 0:
        total = max(done, 1)

    # Tránh hiện 100% giả khi chưa biết tổng (receiver chưa nhận FIN)
    if done > 0 and done == total and label == "download":
        # có thể là ước lượng tạm – vẫn cho hiện
        pass

    pct = min(100, int(done * 100 / total)) if total else 0

    # Chỉ cập nhật khi % đổi (tránh spam)
    key = label
    if _last_progress.get(key) == pct and pct < 100:
        return
    _last_progress[key] = pct

    bar_len = 30
    filled = int(bar_len * pct / 100)
    bar = "█" * filled + "░" * (bar_len - filled)

    # \r = ghi đè cùng 1 dòng, không xuống dòng
    sys.stdout.write(
        f"\r  {Fore.GREEN}{label:8} [{bar}] {pct:3d}% ({done}/{total}){Style.RESET_ALL}   "
    )
    sys.stdout.flush()

    if pct >= 100:
        sys.stdout.write("\n")
        _last_progress[key] = -1   # reset cho lần sau

def _color_reply(reply: str) -> str:
    """Tô màu reply theo mã FTP (2xx xanh, 1xx/3xx vàng, 4xx/5xx đỏ)."""
    code = reply[:3] if len(reply) >= 3 else ""
    if code.startswith("2"):
        return Fore.GREEN + reply + Style.RESET_ALL
    if code.startswith("1") or code.startswith("3"):
        return Fore.YELLOW + reply + Style.RESET_ALL
    if code.startswith("4") or code.startswith("5"):
        return Fore.RED + reply + Style.RESET_ALL
    return reply
# ------------------------------------------------------------------ #
# Class HybridFTPClient – toan bo logic client
# ------------------------------------------------------------------ #
class HybridFTPClient:
    def __init__(self, host: str, port: int = 21):
        """
        Khoi tao client va ket noi Control Channel (TCP) toi server.

        Cac doi so:
            host (str): Dia chi IP hoac ten mien cua server.
            port (int): Cong control channel (mac dinh 21).
        """
        # Tao socket TCP (SOCK_STREAM = co ket noi, tin cay, co thu tu)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        # Timeout 30 giay: neu server khong tra loi thi khong bi treo may
        self.sock.settimeout(30.0)

        # Thuc hien 3-way handshake TCP va ket noi toi server
        self.sock.connect((host, port))

        # Bo dem nhan du lieu TCP.
        # Vi TCP la stream (khong co ranh gioi message) nen phai tu ghep den khi gap \r\n
        # nhan byte rong
        self.buf = b""

        # Che do data channel: "passive" (mac dinh) hoac "active"
        self.mode = "passive"

        # Kieu truyen du lieu: "I" = Binary (Image, video, ...), "A" = ASCII
        self.type_mode = "I"

        # Server FTP luon gui dong 220 Service ready ngay khi accept → doc luon
        print(_color_reply(self._read_reply().strip()))

    def _drain_replies(self, timeout=0.3):
        """Đọc bỏ mọi reply còn sót trong buffer control channel."""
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

    # -------------------- Control channel helpers -------------------- #
    def _read_line(self) -> str:
        """
        Doc dung 1 dong tu control channel (ket thuc bang \\r\\n).

        Gia tri tra ve:
            str: Noi dung dong (da bo \\r\\n).
        """
        # Lap den khi trong buffer xuat hien du 1 dong
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(4096)   # Nhan toi da 4096 byte
            if not chunk:
                # Server da dong ket noi
                raise ConnectionError("Server closed the connection.")
            self.buf += chunk              # Ghep vao buffer

        # Cat dong dau tien, phan con lai giu trong buffer cho lan sau
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode(errors="ignore")  # Bo qua ky tu loi neu co

    def _read_reply(self) -> str:
        """
        Doc dung 1 dong reply don (vi du 200 Command OK).
        Dung cho hau het cac lenh (tru LIST/NLST).
        """
        return self._read_line()

    def _read_multiline(self) -> str:
        """
        #Doc nhieu dong reply (dung cho LIST / NLST).
        #Giang: ->Đọc FTP multi-line (STAT, HELP, FEAT,...)
        Server gui theo mau:
            150 Opening...
            file1.txt
            file2.txt
            226 Transfer complete

        Quy uoc FTP:
            "226-"  → con dong tiep theo
            "226 "  → day la dong cuoi
        """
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
    # ------------------------------------------------------------------ #
    # Hàm xử lý tự động cho các lệnh FTP truyền dữ liệu (Data Transfer)
    # ------------------------------------------------------------------ #
    def execute_data_cmd(self, line: str):
        parts = line.strip().split(maxsplit=1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd in ("STOR", "APPE", "STOU"):
            if not arg or not os.path.isfile(arg):
                print(f" ! Local file not found: {arg}")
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

        data = None
        transfer_ok = False
        try:
            peer = self._handshake(udp, peer_hint)

            if cmd in ("LIST", "NLST"):
                receiver = SRReceiver(udp, max_window=16)
                data = receiver.recv()
                print(data.decode("utf-8", errors="ignore"))
                transfer_ok = True 

            elif cmd == "RETR":
                receiver = SRReceiver(udp, max_window=16)
                data = receiver.recv(progress_cb=lambda d, t: _print_progress(d, t, "download"))
                local_name = arg or "downloaded_file"
                with open(local_name, "wb") as f:
                    f.write(data)
                transfer_ok = True

            elif cmd in ("STOR", "APPE", "STOU"):
                with open(arg, "rb") as f:
                    data = f.read()
                sender = SRSender(udp, peer, max_window=16)
                sender.send(data, progress_cb=lambda d, t: _print_progress(d, t, "upload"))
                transfer_ok = True

            try:
                print(_color_reply(self._read_reply().strip()))
            except Exception:
                    pass

            if transfer_ok and cmd in ("RETR", "STOR", "APPE", "STOU") and data is not None:
                local_hash = hashlib.sha256(data).hexdigest()
                try:
                    remote_hash_reply = self.send_cmd(f"HASH {arg}")
                    self._compare_hash(local_hash, remote_hash_reply)
                except Exception as e:
                    print(f"  ! Hash check failed: {e}")

        except HandshakeError as e:
            print(f"  ! Handshake failed: {e}")
            try: self._read_reply()
            except Exception: pass
        except TransferAborted:
            print("  ! Transfer aborted")
            try: self._read_reply()
            except Exception: pass
        except Exception as e:
            print(f"  ! Data transfer error: {e}")
            try:
                self._read_reply()
            except Exception:
                pass
        finally:
            udp.close()

    def send_cmd_raw(self, line: str) -> str:
        """Gửi lệnh raw thuần qua TCP"""
        self.sock.sendall((line.strip() + "\r\n").encode())
        return self._read_reply()

    def send_cmd(self, line: str) -> str:
        """Alias của send_cmd_raw để tương thích các chỗ gọi cũ."""
        return self.send_cmd_raw(line)
    
    # -------------------- Data channel -------------------- #
    def _open_data_channel(self) -> Tuple[socket.socket, Optional[Tuple[str, int]]]:
        """
        Mo kenh du lieu UDP va dam phan Active/Passive voi server.

        Gia tri tra ve:
            (udp_sock, peer_addr_or_None)
            - Active  : peer_addr = None  (client cho server ket noi toi)
            - Passive : peer_addr = (ip, port)  (client biet dia chi server)
        """
        if self.mode == "active":
            # --- ACTIVE MODE ---
            # Client mo san 1 cong UDP (OS tu chon cong trong)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 0))

            # Lay IP ma server dang thay client
            my_ip = self.sock.getsockname()[0]
            # Neu la localhost thi ep ve 127.0.0.1 cho chac
            if my_ip.startswith("127.") or my_ip == "0.0.0.0":
                my_ip = "127.0.0.1"

            my_port = udp.getsockname()[1]

            # Chuyen port thanh 2 byte theo chuan FTP: p1 = port//256, p2 = port%256
            octets = my_ip.split(".") + [str(my_port // 256), str(my_port % 256)]

            # Gui lenh PORT de bao server: "hay ket noi toi IP:port nay"
            self.send_cmd(f"PORT {','.join(octets)}")

            # peer = None vi client chua biet server se tu dau toi → phai cho
            return udp, None
        else:
            # --- PASSIVE MODE ---
            # Hoi server: "may mo cong di"
            reply = self.send_cmd("PASV")

            try:
                # Parse cu phap: 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)
                inside = reply[reply.find("(") + 1 : reply.find(")")]
                nums = [int(x) for x in inside.split(",")]
                ip = ".".join(str(x) for x in nums[:4])
                # Cong thuc chuan FTP: port = p1*256 + p2
                port = nums[4] * 256 + nums[5]
            except Exception as e:
                raise RuntimeError(f"Cannot parse PASV reply: {reply}") from e

            # Client cung mo 1 socket UDP (de gui/nhan)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 0))

            # Tra ve dia chi server de client biet gui SYN toi dau
            return udp, (ip, port)

    @staticmethod
    def _handshake(udp: socket.socket, peer_hint: Optional[Tuple[str, int]]):
        """
        Thuc hien bat tay 3 buoc (SYN / SYN-ACK / ACK) tren UDP.

        Luu y quan trong:
            - FTP Active  → server ket noi toi client → client phai cho (passive)
            - FTP Passive → client ket noi toi server → client gui SYN truoc (active)
        """
        if peer_hint is None:
            # Active mode: client la ben cho SYN
            return handshake_passive(udp)
        # Passive mode: client la ben gui SYN truoc
        return handshake_active(udp, peer_hint)

    def list_dir(self, arg: str = ""):
        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            print(f"  ! Cannot open data channel: {e}")
            return

        cmd_str = f"LIST {arg}".strip()
        print(_color_reply(self.send_cmd(cmd_str).strip()))

        try:
            peer = self._handshake(udp, peer_hint)
            receiver = SRReceiver(udp, max_window=16)
            data = receiver.recv()
            print(data.decode("utf-8", errors="ignore"))
            print(_color_reply(self._read_reply().strip()))  # Read 226
        except Exception as e:
            print(f"  ! List error: {e}")
        finally:
            udp.close()

    # -------------------- put / get -------------------- #
    def put(self, local_path: str, remote_name: str = None,
            window: int = 16, timeout: float = 0.4):
        """
        Upload file tu may local len server (lenh STOR).

        Cac doi so:
            local_path  (str)  : Duong dan file o may client.
            remote_name (str)  : Ten file tren server (mac dinh lay ten local).
            window      (int)  : Kich thuoc cua so Selective Repeat.
            timeout     (float): Thoi gian cho ACK truoc khi gui lai (giay).
        """
        # Kiem tra file local co ton tai khong
        if not os.path.isfile(local_path):
            print(f"  ! Local file not found: {local_path}")
            return

        # Neu khong chi dinh ten remote thi dung ten file local
        remote_name = remote_name or os.path.basename(local_path)

        # Doc toan bo file o che do binary (giu nguyen moi byte)
        with open(local_path, "rb") as f:
            data = f.read()

        # Tinh hash local truoc khi gui (de sau nay so sanh toan ven)
        local_hash = hashlib.sha256(data).hexdigest()

        # Mo kenh UDP + dam phan Active/Passive
        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            print(f"  ! Cannot open data channel: {e}")
            return

        # Gui lenh STOR tren control channel (TCP)
        reply150 = self.send_cmd(f"STOR {remote_name}")
        print(_color_reply(reply150.strip()))

        try:
            # Bat tay truoc khi truyen du lieu
            peer = self._handshake(udp, peer_hint)

            # Tao sender Selective Repeat va gui file
            sender = SRSender(udp, peer, max_window=window, timeout=timeout)
            sender.send(data, progress_cb=lambda d, t: _print_progress(d, t, "upload"))

            # Doc reply 226 Transfer complete
            print(self._read_reply().strip())
        except HandshakeError as e:
            print(f"  ! Handshake failed: {e}")
        except TransferAborted:
            print("  ! Transfer aborted")
        except Exception as e:
            print(f"  ! Upload error: {e}")
        finally:
            # Luon dong socket UDP sau khi xong (du thanh cong hay that bai)
            udp.close()

        # Hoi server hash cua file vua nhan va so sanh
        remote_hash_reply = self.send_cmd(f"HASH {remote_name}")
        self._compare_hash(local_hash, remote_hash_reply)

    def get(self, remote_name: str, local_path: str = None, window: int = 16):
        """
        Download file tu server ve may local (lenh RETR).

        Cac doi so:
            remote_name (str): Ten file tren server.
            local_path  (str): Ten file se luu o local (mac dinh = remote_name).
            window      (int): Kich thuoc cua so nhan.
        """
        local_path = local_path or remote_name

        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            print(f"  ! Cannot open data channel: {e}")
            return

        # Gui lenh RETR tren control channel
        print(_color_reply(self.send_cmd(f"RETR {remote_name}").strip()))

        try:
            peer = self._handshake(udp, peer_hint)

            # Tao receiver va nhan file (tu dong ACK + sap xep goi)
            receiver = SRReceiver(udp, max_window=window)
            data = receiver.recv(progress_cb=lambda d, t: _print_progress(d, t, "download"))

            # Ghi file o che do binary
            with open(local_path, "wb") as f:
                f.write(data)

            # Doc reply 226
            print(_color_reply(self._read_reply().strip()))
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

        # Tinh hash local va so sanh voi hash server
        local_hash = hashlib.sha256(data).hexdigest()
        remote_hash_reply = self.send_cmd(f"HASH {remote_name}")
        self._compare_hash(local_hash, remote_hash_reply)

    @staticmethod
    def _compare_hash(local_hash: str, remote_hash_reply: str):
        print(f" " + _color_reply(remote_hash_reply.strip()))
        upper = remote_hash_reply.upper()

        if "SHA256" in upper or "MD5" in upper:
            remote_hash = remote_hash_reply.strip().split()[-1]
            if remote_hash.lower() == local_hash.lower():
                print(Fore.GREEN + Style.BRIGHT + "  ✓ Integrity verified (SHA-256 matched)" + Style.RESET_ALL)
            else:
                print(Fore.RED + Style.BRIGHT + "  ✗ INTEGRITY MISMATCH!" + Style.RESET_ALL)
                print(f"    local : {local_hash}")
                print(f"    remote: {remote_hash}")
        else:
            print("  (Server did not return a hash)")


# Các lệnh FTP bắt buộc phải qua kênh Data UDP
DATA_COMMANDS = {"LIST", "NLST", "RETR", "STOR", "APPE", "STOU"}


def repl(host: str, port: int):
    client = HybridFTPClient(host, port)
    print()
    # Độ rộng bên trong khung = 58 ký tự (không tính 2 dấu ║)
    INNER = 58

    def box_line(text: str) -> str:
        """Căn text vừa khít INNER cột, không bị lệch."""
        # Cắt nếu dài quá, pad nếu ngắn
        text = text[:INNER].ljust(INNER)
        return Fore.CYAN + Style.BRIGHT + "║" + text + "║"

    print(Fore.CYAN + Style.BRIGHT + "╔" + "═" * INNER + "╗")
    print(box_line("HYBRID FTP CLIENT  •  TCP + UDP/RDT".center(INNER)))
    print(Fore.CYAN + Style.BRIGHT + "╠" + "═" * INNER + "╣")
    print(box_line(f"  Server : {host}:{port}"))
    print(Fore.CYAN + Style.BRIGHT + "╚" + "═" * INNER + "╝")
    print(Fore.YELLOW + "  Type HELP for commands  |  QUIT to exit")
    print()

    while True:
        try:
            line = input(Fore.CYAN + Style.BRIGHT + "FTP" + Fore.WHITE + "> " + Style.RESET_ALL).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not line:
            continue

        parts = line.split(maxsplit=1)
        cmd_upper = parts[0].upper()

        # Nếu là lệnh QUIT -> Thoát
        if cmd_upper == "QUIT":
            try:
                client._drain_replies()
                print(_color_reply(client.send_cmd_raw("QUIT").strip()))
            except Exception:
                pass
            break

        # Nếu người dùng đổi mode thủ công qua TYPE hoặc MODE
        if cmd_upper == "MODE":
            # MODE S = Stream (mặc định), nhưng project dùng passive/active
            # tạm thời map MODE → passive
            client.mode = "passive"
            print(_color_reply(client.send_cmd_raw(line).strip()))
            continue
        elif cmd_upper == "PORT":
            client.mode = "active"
            # vẫn gửi lệnh PORT thật lên server
            print("200 Switching to Active mode.")
            print(" (Client will send real PORT automatically on next da command)")
            continue

        # Nếu lệnh thuộc nhóm truyền Data (LIST, RETR, STOR, ...) -> Gọi hàm xử lý Data
        if cmd_upper in DATA_COMMANDS:
            client.execute_data_cmd(line)
        else:
            # Các lệnh Control thuần (USER, PASS, PWD, CWD, PASV, PORT, DELE, HASH,...)
            client.sock.sendall((line.strip() +"\r\n").encode())

            if cmd_upper in ("STAT", "HELP"):
                print(_color_reply(client._read_multiline().strip()))
            else:
                print(_color_reply(client._read_reply().strip()))
# ------------------------------------------------------------------ #
# Diem vao chuong trinh
# ------------------------------------------------------------------ #
if __name__ == "__main__":
    # Neu khong truyen tham so thi mac dinh localhost:2121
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