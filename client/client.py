#!/usr/bin/env python3
"""
client/client.py
Hybrid FTP Client — TCP control channel + UDP/RDT data channel.

[THAY ĐỔI so với bản gốc]
  - Tách toàn bộ UI/rendering sang client/ui.py  → file này giảm ~350 dòng
  - HybridFTPClient chỉ chứa logic socket/protocol
  - execute_data_cmd() refactor: tách _run_transfer_worker() ra method riêng
  - Thêm RENAME (RNFR/RNTO) vào repl()
  - Thêm STOU vào DATA_COMMANDS
  - [GIỮ NGUYÊN] toàn bộ protocol logic: handshake, SR, ABOR, hash check
"""
import hashlib
import os
import select
import socket
import sys
import threading
import time
from typing import Optional, Tuple

# ── Path setup ────────────────────────────────────────────────────────────────
CURRENT_DIR  = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# ── Internal imports ──────────────────────────────────────────────────────────
from common.rdt import (
    SRSender, SRReceiver,
    handshake_active, handshake_passive,
    HandshakeError, TransferAborted,
)
from common.utils import to_net_ascii, from_net_ascii
from client.ui import (
    HAS_RICH, console,
    print_reply, print_progress_fallback, make_progress,
    render_listing, show_integrity, show_transfer_summary,
    show_welcome, show_session, show_help,
    human_size,
)

# Lệnh cần mở data channel
DATA_COMMANDS = {"LIST", "NLST", "RETR", "STOR", "APPE", "STOU"}


# ── Client class ───────────────────────────────────────────────────────────────
class HybridFTPClient:
    """
    FTP Client với control channel TCP và data channel UDP/RDT.

    Attributes
    ----------
    host, port   : địa chỉ server
    sock         : TCP control socket
    mode         : "passive" | "active"
    type_mode    : "I" (binary) | "A" (ASCII)
    """

    def __init__(self, host: str, port: int = 21):
        self.host         = host
        self.port         = port
        self.mode         = "passive"
        self.type_mode    = "I"
        self.username     = ""
        self.login_time   = time.strftime("%H:%M:%S")
        self.uploads      = 0
        self.downloads    = 0
        self.connected_at = time.time()

        # TCP control connection
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(30.0)
        self.sock.connect((host, port))
        self._buf = b""

        # Đọc banner 220
        banner = self._read_reply().strip()
        print_reply(banner)
        show_welcome(host, port, self.mode, self.type_mode)

    # ── Control channel I/O ────────────────────────────────────────────────────
    def _read_line(self) -> str:
        while b"\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("Server closed the connection.")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\r\n", 1)
        return line.decode(errors="ignore")

    def _read_reply(self) -> str:
        return self._read_line()

    def _read_multiline(self) -> str:
        """Đọc reply nhiều dòng (code- ... code space)."""
        first = self._read_line()
        if len(first) < 4 or first[3] != "-":
            return first
        code  = first[:3]
        lines = [first]
        while True:
            line = self._read_line()
            lines.append(line)
            if line.startswith(code + " "):
                break
        return "\r\n".join(lines)

    def _drain_replies(self, timeout: float = 0.3):
        """Đọc bỏ các reply còn trong buffer (dùng trước QUIT)."""
        self.sock.settimeout(timeout)
        try:
            while self._read_line():
                pass
        except Exception:
            pass
        finally:
            self.sock.settimeout(30.0)

    def send_cmd(self, line: str) -> str:
        """Gửi lệnh FTP và đọc reply đơn dòng."""
        self.sock.sendall((line.strip() + "\r\n").encode())
        return self._read_reply()

    # ── Data channel setup ─────────────────────────────────────────────────────
    def _open_data_channel(self) -> Tuple[socket.socket, Optional[Tuple[str, int]]]:
        """
        Mở UDP socket cho data channel.

        Returns (udp_sock, peer_hint)
          - peer_hint = None  → passive handshake (server gọi trước)
          - peer_hint = (ip, port) → active handshake (client gọi trước)
        """
        if self.mode == "active":
            udp    = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 0))
            my_ip  = self.sock.getsockname()[0] or "127.0.0.1"
            if my_ip.startswith("127.") or my_ip == "0.0.0.0":
                my_ip = "127.0.0.1"
            p1, p2 = divmod(udp.getsockname()[1], 256)
            octets = my_ip.split(".") + [str(p1), str(p2)]
            self.send_cmd(f"PORT {','.join(octets)}")
            return udp, None

        # Passive mode
        reply  = self.send_cmd("PASV")
        try:
            inside = reply[reply.find("(") + 1: reply.find(")")]
            nums   = [int(x) for x in inside.split(",")]
            ip     = ".".join(str(x) for x in nums[:4])
            port   = nums[4] * 256 + nums[5]
        except Exception as exc:
            raise RuntimeError(f"Cannot parse PASV reply: {reply}") from exc
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("0.0.0.0", 0))
        return udp, (ip, port)

    @staticmethod
    def _do_handshake(udp: socket.socket, peer_hint: Optional[Tuple[str, int]]):
        """Thực hiện handshake phù hợp với chế độ active/passive."""
        return handshake_active(udp, peer_hint) if peer_hint else handshake_passive(udp)

    # ── Transfer worker (chạy trong thread riêng) ─────────────────────────────
    def _run_transfer_worker(self, cmd: str, arg: str, udp: socket.socket,
                             peer_hint, abort_event: threading.Event,
                             result: dict):
        """
        [THAY ĐỔI] Tách logic transfer ra method riêng thay vì hàm lồng (nested function).
        Chạy trong daemon thread, ghi kết quả vào dict `result`.
        """
        progress = make_progress()
        task_id  = None
        start_ts = time.time()

        try:
            peer = self._do_handshake(udp, peer_hint)

            # ── LIST / NLST ──────────────────────────────────────────────────
            if cmd in ("LIST", "NLST"):
                data           = SRReceiver(udp, max_window=16).recv(abort_event=abort_event)
                result["data"] = data
                result["ok"]   = True

            # ── RETR ────────────────────────────────────────────────────────
            elif cmd == "RETR":
                receiver = SRReceiver(udp, max_window=16)

                def on_rx(done, total):
                    result["bytes"] = done
                    if progress and task_id is not None:
                        kw = {"completed": done, "total": total} if total > 0 else {"completed": done}
                        progress.update(task_id, **kw)

                if progress:
                    progress.start()
                    task_id = progress.add_task(
                        f"Downloading [bright_white]{arg or 'file'}[/]", total=None)

                data = receiver.recv(
                    progress_cb=on_rx if progress else
                                lambda d, t: print_progress_fallback(d, t, "download"),
                    abort_event=abort_event,
                )

                if progress:
                    progress.update(task_id, completed=len(data) if data else 0,
                                    total=len(data) if data else 0)
                    progress.stop()

                if self.type_mode == "A" and data:
                    data = from_net_ascii(data)
                local_name = arg or "downloaded_file"
                with open(local_name, "wb") as f:
                    f.write(data)
                result.update(data=data, ok=True, bytes=len(data), remote_name=arg)

            # ── STOR / APPE / STOU ─────────────────────────────────────────
            elif cmd in ("STOR", "APPE", "STOU"):
                with open(arg, "rb") as f:
                    data = f.read()
                if self.type_mode == "A":
                    data = to_net_ascii(data)
                total = len(data)
                result["bytes"] = total

                def on_tx(done, total_):
                    if progress and task_id is not None:
                        progress.update(task_id, completed=done, total=total_)

                if progress:
                    progress.start()
                    task_id = progress.add_task(
                        f"Uploading [bright_white]{os.path.basename(arg)}[/]", total=total)

                SRSender(udp, peer, max_window=16).send(
                    data,
                    progress_cb=on_tx if progress else
                                lambda d, t: print_progress_fallback(d, t, "upload"),
                    abort_event=abort_event,
                )

                if progress:
                    progress.update(task_id, completed=total, total=total)
                    progress.stop()

                result.update(data=data, ok=True, remote_name=os.path.basename(arg))

        except TransferAborted:
            result["aborted"] = True
        except HandshakeError as exc:
            result["error"] = f"handshake: {exc}"
        except Exception as exc:
            result["error"] = str(exc)
        finally:
            result["elapsed"] = time.time() - start_ts
            if progress:
                try: progress.stop()
                except Exception: pass
            try: udp.close()
            except Exception: pass

    # ── execute_data_cmd ───────────────────────────────────────────────────────
    def execute_data_cmd(self, line: str):
        """
        Thực thi lệnh cần data channel (LIST/NLST/RETR/STOR/APPE/STOU).
        Transfer chạy trong thread riêng; main thread lắng nghe ABOR/Ctrl+C.
        """
        parts = line.strip().split(maxsplit=1)
        cmd   = parts[0].upper()
        arg   = parts[1] if len(parts) > 1 else ""

        # Kiểm tra file local tồn tại (upload)
        if cmd in ("STOR", "APPE", "STOU") and not os.path.isfile(arg):
            msg = f"  ! Local file not found: {arg}"
            if HAS_RICH: console.print(f"[bright_red]{msg}[/]")
            else:        print(msg)
            return

        # Mở data channel
        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as exc:
            msg = f"  ! Cannot open data channel: {exc}"
            if HAS_RICH: console.print(f"[bright_red]{msg}[/]")
            else:        print(msg)
            return

        # Gửi lệnh → server trả 150
        reply150 = self.send_cmd(line)
        print_reply(reply150)
        if not reply150.startswith("1"):
            udp.close()
            return

        # State dùng chung giữa threads
        abort_event = threading.Event()
        result = {
            "data": None, "ok": False, "aborted": False,
            "error": None, "bytes": 0, "elapsed": 0.0,
            "remote_name": os.path.basename(arg) if arg else "",
        }

        # Khởi động transfer thread
        t = threading.Thread(
            target=self._run_transfer_worker,
            args=(cmd, arg, udp, peer_hint, abort_event, result),
            daemon=True,
        )
        t.start()

        hint = "(Type ABOR + Enter, or Ctrl+C, to abort transfer)"
        if HAS_RICH:
            console.print(f"[yellow]  {hint}[/]")
        else:
            print(f"  {hint}")
        progress = None
        # ── Lắng nghe ABOR (không dùng thread readline — tránh nuốt lệnh sau) ──
        abor_sent = False
        line_buf = ""

        try:
            while t.is_alive():
                if abort_event.is_set():
                    abor_sent = True
                    break

                if sys.platform == "win32":
                    try:
                        import msvcrt
                        if msvcrt.kbhit():
                            ch = msvcrt.getwch()
                            if ch in ("\r", "\n"):
                                if line_buf.strip().upper().startswith("ABOR"):
                                    abor_sent = True
                                    abort_event.set()
                                    try:
                                        self.sock.sendall(b"ABOR\r\n")
                                    except Exception:
                                        pass
                                    if progress:
                                        try:
                                            progress.stop()
                                        except Exception:
                                            pass
                                    if HAS_RICH:
                                        console.print("[yellow]  → ABOR sent[/]")
                                    else:
                                        print("  → ABOR sent")
                                    break
                                line_buf = ""
                            elif ch in ("\x08", "\b"):          # Backspace
                                line_buf = line_buf[:-1]
                            elif ch == "\x03":                  # Ctrl+C
                                raise KeyboardInterrupt
                            else:
                                line_buf += ch
                    except ImportError:
                        pass
                    time.sleep(0.05)
                else: 
                    #MacOs/Linux
                    try:
                        ready, _, _ = select.select([sys.stdin], [], [], 0.25)
                    except (ValueError, OSError):
                        t.join(timeout=0.25)
                        continue
                    if ready:
                        line = sys.stdin.readline()
                        if line and line.strip().upper().startswith("ABOR"):
                            abor_sent = True
                            abort_event.set()
                            try:
                                self.sock.sendall(b"ABOR\r\n")
                            except Exception:
                                pass
                            if progress:
                                try:
                                    progress.stop()
                                except Exception:
                                    pass
                            if HAS_RICH:
                                console.print("[yellow]  → ABOR sent[/]")
                            else:
                                print("  → ABOR sent")
                            break

        except KeyboardInterrupt:
            abor_sent = True
            abort_event.set()
            if progress:
                try:
                    progress.stop()
                except Exception:
                    pass
            try:
                self.sock.sendall(b"ABOR\r\n")
            except Exception:
                pass
            if HAS_RICH:
                console.print("\n[yellow]  → ABOR sent (Ctrl+C)[/]")
            else:
                print("\n  → ABOR sent (Ctrl+C)")

        t.join(timeout=30.0)

        # ── Drain final server replies ─────────────────────────────────────
        try:
            self.sock.settimeout(2.0)
            while True:
                reply = self._read_reply()
                print_reply(reply)
                code = reply[:3]
                if code and code[0] in ("2", "4", "5"):
                    if code == "426":
                        try: print_reply(self._read_reply())
                        except Exception: pass
                    break
        except Exception:
            pass
        finally:
            self.sock.settimeout(30.0)

        # ── Hiển thị kết quả ──────────────────────────────────────────────
        if result["aborted"] or abor_sent:
            msg = "  ! Transfer aborted"
            if HAS_RICH: console.print(f"[bright_red]{msg}[/]")
            else:        print(msg)
            return

        if result["error"]:
            prefix = "Handshake failed" if "handshake" in result["error"] else "Data transfer error"
            msg    = f"  ! {prefix}: {result['error']}"
            if HAS_RICH: console.print(f"[bright_red]{msg}[/]")
            else:        print(msg)
            return

        # LIST / NLST
        if cmd in ("LIST", "NLST") and result["data"] is not None:
            render_listing(result["data"])
            return

        # Upload / Download summary + integrity
        if result["ok"] and cmd in ("RETR", "STOR", "APPE", "STOU") and result["data"]:
            if cmd == "RETR":
                self.downloads += 1
                action = "Download"
            else:
                self.uploads += 1
                action = "Upload"

            show_transfer_summary(action, result["remote_name"],
                                  result["bytes"], result["elapsed"])

            # SHA-256 integrity check
            local_hash = hashlib.sha256(result["data"]).hexdigest()
            hash_name = result["remote_name"]
            if cmd == "STOU":
                if HAS_RICH:
                    console.print("[yellow]  ! STOU: skipping HASH check (filename may have been changed by server)[/]")
                else:
                    print("  ! STOU: skipping HASH check (filename may have been changed by server)")
            else:
                try:
                    remote_reply = self.send_cmd(f"HASH {hash_name}")
                    show_integrity(local_hash, remote_reply)
                except Exception as exc:
                    msg = f"  ! Hash check failed: {exc}"
                    if HAS_RICH: console.print(f"[yellow]{msg}[/]")
                    else:        print(msg)

    # ── Prompt ────────────────────────────────────────────────────────────────
    def _prompt(self) -> str:
        user = self.username or "anon"
        if HAS_RICH:
            return (f"[bright_cyan]ftp://[/][bright_white]{user}[/]"
                    f"[dim]@{self.host}[/] [bright_cyan]>[/] ")
        return f"ftp://{user}@{self.host} > "
    
def input_with_pass_mask(prompt: str) -> str:
    """
    Đọc 1 dòng lệnh.
    Nếu bắt đầu bằng PASS  → hiện bình thường đến hết "PASS ",
    phần mật khẩu sau đó hiện thành *.
    """
    if sys.platform == "win32":
        import msvcrt
        sys.stdout.write(prompt)
        sys.stdout.flush()
        buf = []
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                break
            if ch in ("\x08", "\b"):          # Backspace
                if buf:
                    buf.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            if ch == "\x03":                  # Ctrl+C
                raise KeyboardInterrupt
            if ch == "\x1b":                  # Esc — bỏ qua
                continue
            buf.append(ch)
            line = "".join(buf)
            upper = line.upper()
            # Đã gõ xong "PASS " → các ký tự sau ẩn bằng *
            if upper.startswith("PASS ") and len(line) > 5:
                sys.stdout.write("*")
            else:
                sys.stdout.write(ch)
            sys.stdout.flush()
        return "".join(buf)
    else:
        # Linux/macOS: dùng tty + termios nếu có, fallback input()
        try:
            import termios
            import tty
            fd = sys.stdin.fileno()
            old = termios.tcgetattr(fd)
            sys.stdout.write(prompt)
            sys.stdout.flush()
            buf = []
            try:
                tty.setraw(fd)
                while True:
                    ch = sys.stdin.read(1)
                    if ch in ("\r", "\n"):
                        sys.stdout.write("\n")
                        sys.stdout.flush()
                        break
                    if ch in ("\x7f", "\b"):
                        if buf:
                            buf.pop()
                            sys.stdout.write("\b \b")
                            sys.stdout.flush()
                        continue
                    if ch == "\x03":
                        raise KeyboardInterrupt
                    buf.append(ch)
                    line = "".join(buf)
                    if line.upper().startswith("PASS ") and len(line) > 5:
                        sys.stdout.write("*")
                    else:
                        sys.stdout.write(ch)
                    sys.stdout.flush()
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
            return "".join(buf)
        except Exception:
            return input(prompt)

# ── REPL ───────────────────────────────────────────────────────────────────────
def repl(host: str, port: int):
    """Vòng lặp tương tác chính (Read-Eval-Print-Loop)."""
    client = HybridFTPClient(host, port)

    while True:
        try:
            # Dùng mask để ẩn mật khẩu ngay sau PASS
            raw_prompt = client._prompt()
            # Rich prompt có markup → in plain khi dùng mask
            if HAS_RICH:
                # In prompt Rich rồi đọc bằng mask (prompt rỗng)
                console.print(raw_prompt, end="")
                line = input_with_pass_mask("").strip()
            else:
                line = input_with_pass_mask(raw_prompt).strip()
        except (EOFError, KeyboardInterrupt):
            if HAS_RICH: console.print()
            else:        print()
            break

        if not line:
            continue

        parts     = line.split(maxsplit=1)
        cmd_upper = parts[0].upper()
        arg       = parts[1] if len(parts) > 1 else ""

        # Cập nhật username cho prompt
        if cmd_upper == "USER" and arg:
            client.username   = arg.strip()
            client.login_time = time.strftime("%H:%M:%S")

                # ── PASS: ẩn mật khẩu khi gõ ──────────────────────────────────────
        # if cmd_upper == "PASS":
        #     import getpass
        #     # Luôn hỏi lại bằng getpass để không hiện ra màn hình
        #     # (bỏ qua arg nếu user gõ PASS xxx trên cùng một dòng)
        #     try:
        #         password = getpass.getpass("Password: ")
        #     except (EOFError, KeyboardInterrupt):
        #         print()
        #         continue
        #     print_reply(client.send_cmd(f"PASS {password}"))
        #     continue

        # ── Lệnh local (không gửi lên server) ────────────────────────────
        if cmd_upper in ("QUIT", "EXIT"):
            try:
                client._drain_replies()
                print_reply(client.send_cmd("QUIT"))
            except Exception:
                pass
            break

        if cmd_upper in ("CLS", "CLEAR"):
            if HAS_RICH: console.clear()
            else:        os.system("cls" if os.name == "nt" else "clear")
            show_welcome(client.host, client.port, client.mode, client.type_mode)
            continue

        if cmd_upper in ("HELP", "?"):
            show_help()
            continue

        if cmd_upper in ("STATUS", "SESSION"):
            show_session(client.username, client.host, client.port,
                         client.login_time, client.mode,
                         client.uploads, client.downloads, client.connected_at)
            continue

        if cmd_upper == "MODE":
            if arg.lower() in ("active", "passive"):
                client.mode = arg.lower()
                msg = f"  → data-channel mode = {client.mode}"
                if HAS_RICH: console.print(f"[bright_green]{msg}[/]")
                else:        print(msg)
            else:
                print_reply(client.send_cmd(line))
            continue

        if cmd_upper == "PORT":
            # Người dùng gõ PORT → chuyển chế độ active; PORT thực gửi tự động khi cần
            client.mode = "active"
            if HAS_RICH:
                console.print("[bright_green]200 Switching to Active mode.[/]")
                console.print("[dim] (PORT will be sent automatically when the data command is executed.)[/]")
            else:
                print("200 Switching to Active mode.")
            continue

        if cmd_upper == "TYPE":
            if arg.upper().strip() in ("A", "I"):
                client.type_mode = arg.upper().strip()
            print_reply(client.send_cmd(line))
            continue

        # [THAY ĐỔI] Thêm RENAME shortcut: "RENAME old new"
        if cmd_upper == "RENAME":
            names = arg.split(maxsplit=1)
            if len(names) == 2:
                r1 = client.send_cmd(f"RNFR {names[0]}")
                print_reply(r1)
                if r1.startswith("3"):
                    print_reply(client.send_cmd(f"RNTO {names[1]}"))
            else:
                print("Usage: RENAME <old_name> <new_name>")
            continue

        # ── Lệnh data channel ─────────────────────────────────────────────
        if cmd_upper in DATA_COMMANDS:
            client.execute_data_cmd(line)
        else:
            # Gửi thẳng lên server
            client.sock.sendall((line.strip() + "\r\n").encode())
            if cmd_upper == "STAT":
                print_reply(client._read_multiline())
            else:
                print_reply(client._read_reply())


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) >= 2 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) >= 3 else 21
    if HAS_RICH:
        console.print(f"[dim]Connecting to {host}:{port} …[/]")
    else:
        print(f"Connecting to {host}:{port} ...")
    try:
        repl(host, port)
    except ConnectionRefusedError:
        msg = f"Cannot connect to {host}:{port}. Make sure the server is running."
        if HAS_RICH: console.print(f"[bright_red]{msg}[/]")
        else:        print(msg)
    except Exception as exc:
        if HAS_RICH: console.print(f"[bright_red]Fatal error: {exc}[/]")
        else:        print(f"Fatal error: {exc}")
