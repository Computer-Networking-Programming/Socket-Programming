#!/usr/bin/env python3
"""
client/client.py
CloudVault Hybrid FTP Client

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
_last_pct = {}

def _print_progress(done: int, total: int, label: str = "progress"):
    """
    Chuc nang: In va cap nhat thanh tien trinh (progress bar) tren Terminal.

    Cac doi so:
        done  (int): So goi / so byte da xu ly xong.
        total (int): Tong so goi / tong so can xu ly de dat 100%.
        label (str): Nhan cua tien trinh (vi du "upload", "download").

    Gia tri tra ve:
        None (chi in ra man hinh, khong tra ve gi).
    """
    # Ep total toi thieu bang 1 de tranh chia cho 0
    total = max(total, 1)

    # Tinh phan tram nguyen. min(100, ...) dam bao khong bao gio > 100%
    pct = min(100, int(done * 100 / total))

    # Chi in khi % thay doi HOAC khi da hoan thanh (tranh spam)
    if pct != _last_pct.get(label, -1) or done >= total:
        # Luu lai % vua in de so sanh lan sau
        _last_pct[label] = pct

        # Tao thanh 25 ky tu. Moi ky tu '#' = 4% (vi 100/25 = 4)
        bar = "#" * (pct // 4) + "-" * (25 - pct // 4)

        # \r dua con tro ve dau dong → dong moi de len dong cu (hieu ung dong)
        # {pct:3d} dam bao so % luon chiem 3 o, giao dien khong bi lech
        sys.stdout.write(f"\r  [{bar}] {pct:3d}%  ({done}/{total}) {label}")

        # Ep day du lieu tu buffer ra man hinh ngay lap tuc
        sys.stdout.flush()

        # Khi da xong 100% thi xuong dong, chuan bi in dong tiep theo
        if done >= total:
            sys.stdout.write("\n")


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
        print(self._read_reply().strip())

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
        Doc nhieu dong reply (dung cho LIST / NLST).

        Server gui theo mau:
            150 Opening...
            file1.txt
            file2.txt
            226 Transfer complete

        Quy uoc FTP:
            "226-"  → con dong tiep theo
            "226 "  → day la dong cuoi
        """
        lines = [self._read_line()]          # Doc dong 150 dau tien
        while True:
            nxt = self._read_line()
            lines.append(nxt)
            # Neu gap dong co dang "xyz " (3 so + dau cach) → la dong ket thuc
            if len(nxt) >= 3 and nxt[:3].isdigit() and nxt[3:4] == " ":
                break
        return "\r\n".join(lines)

    def send_cmd(self, line: str) -> str:
        """
        Gui mot lenh FTP len server qua control channel va doc reply.

        Cac doi so:
            line (str): Lenh can gui (vi du "USER anh", "LIST", "STOR a.txt").

        Gia tri tra ve:
            str: Toan bo reply ma server tra ve.
        """
        # Gui lenh + them \\r\\n dung chuan FTP
        self.sock.sendall((line.strip() + "\r\n").encode())

        # Lay ten lenh (chu dau tien) de biet cach doc reply
        cmd = line.strip().split(" ", 1)[0].upper()

        # LIST va NLST tra ve nhieu dong → dung _read_multiline
        if cmd in ("LIST", "NLST"):
            return self._read_multiline()
        # Cac lenh con lai chi tra ve 1 dong
        return self._read_reply()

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
            print(self.send_cmd(f"PORT {','.join(octets)}").strip())

            # peer = None vi client chua biet server se tu dau toi → phai cho
            return udp, None
        else:
            # --- PASSIVE MODE ---
            # Hoi server: "may mo cong di"
            reply = self.send_cmd("PASV")
            print(reply.strip())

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
        print(reply150.strip())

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
        print(self.send_cmd(f"RETR {remote_name}").strip())

        try:
            peer = self._handshake(udp, peer_hint)

            # Tao receiver va nhan file (tu dong ACK + sap xep goi)
            receiver = SRReceiver(udp, max_window=window)
            data = receiver.recv(progress_cb=lambda d, t: _print_progress(d, t, "download"))

            # Ghi file o che do binary
            with open(local_path, "wb") as f:
                f.write(data)

            # Doc reply 226
            print(self._read_reply().strip())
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
        """
        So sanh hash local voi hash server tra ve.
        Muc dich: dam bao file khong bi hong trong luc truyen (Excellent level).
        """
        print(f"  {remote_hash_reply.strip()}")
        upper = remote_hash_reply.upper()

        # Chi xu ly neu server that su tra ve hash
        if "SHA256" in upper or "MD5" in upper:
            # Lay chuoi hash (phan tu cuoi cung sau khi split)
            remote_hash = remote_hash_reply.strip().split()[-1]
            status = "OK - integrity verified" if remote_hash == local_hash else "MISMATCH!"
            print(f"  local  {local_hash}")
            print(f"  remote {remote_hash}")
            print(f"  >> {status}")
        else:
            print("  (Server did not return a hash)")


# ------------------------------------------------------------------ #
# Alias va vong lap tuong tac (REPL)
# ------------------------------------------------------------------ #
# Tu dien anh xa lenh ngan cua nguoi dung sang lenh FTP chuan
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
    """
    Vong lap tuong tac: nhan lenh tu nguoi dung, goi client xu ly, in ket qua.
    """
    client = HybridFTPClient(host, port)
    print("=" * 60)
    print("  CloudVault Hybrid FTP Client")
    print("  Type 'help' for commands")
    print("=" * 60)

    while True:
        try:
            line = input("cloudvault> ").strip()
        except (EOFError, KeyboardInterrupt):
            # Ctrl+C hoac Ctrl+D → thoat nhe nhang
            print()
            break

        if not line:
            continue

        low = line.lower()

        # --- Thoat ---
        if low in ("quit", "exit", "bye"):
            try:
                print(client.send_cmd("QUIT").strip())
            except Exception:
                pass
            break

        # --- Doi mode Active/Passive ---
        if low.startswith("mode "):
            m = low.split(maxsplit=1)[1]
            if m in ("active", "passive"):
                client.mode = m
                print(f"  -> Data channel mode set to: {m}")
            else:
                print("  usage: mode active | passive")
            continue

        # --- Doi TYPE A/I ---
        if low.startswith("type "):
            t = low.split(maxsplit=1)[1].upper()
            if t in ("A", "I"):
                client.type_mode = t
                print(client.send_cmd(f"TYPE {t}").strip())
            else:
                print("  usage: type A | I")
            continue

        # --- Upload ---
        if low.startswith("put "):
            args = line.split()[1:]
            if not args:
                print("  usage: put <local_file> [remote_name]")
            else:
                client.put(*args)
            continue

        # --- Download ---
        if low.startswith("get "):
            args = line.split()[1:]
            if not args:
                print("  usage: get <remote_file> [local_name]")
            else:
                client.get(*args)
            continue

        # --- Help ---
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

        # --- Xu ly cac lenh con lai ---
        parts = line.split(maxsplit=1)
        verb = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""

        # rename can 2 lenh lien tiep theo chuan FTP
        if verb == "rename" and " " in rest:
            old, new = rest.split(maxsplit=1)
            print(client.send_cmd(f"RNFR {old}").strip())
            print(client.send_cmd(f"RNTO {new}").strip())
            continue

        # Neu la alias thi doi thanh lenh chuan roi gui
        if verb in ALIASES:
            cmd = f"{ALIASES[verb]} {rest}".strip()
            print(client.send_cmd(cmd).strip())
        else:
            # Gui nguyen lenh raw len server
            print(client.send_cmd(line).strip())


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