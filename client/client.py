#!/usr/bin/env python3
"""
client/client.py
Hybrid FTP Client  •  Professional CLI (Rich)

- Control channel: TCP
- Data channel   : UDP + Selective Repeat RDT
- Active / Passive mode
- Binary + ASCII (TYPE I / TYPE A)
- SHA-256 integrity check after STOR/RETR
- ABOR mid-transfer (type ABOR or Ctrl+C while transferring)

UI style: Cyber Security + Enterprise CLI (Rich panels / tables / progress)
"""
import hashlib
import os
import re
import select
import socket
import sys
import threading
import time
from typing import Optional, Tuple, List, Dict

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import (
        Progress,
        BarColumn,
        TextColumn,
        DownloadColumn,
        TransferSpeedColumn,
        TimeRemainingColumn,
        SpinnerColumn,
    )
    from rich.text import Text
    from rich.align import Align
    from rich.rule import Rule
    from rich.style import Style
    from rich import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

# Fallback colorama-style if Rich is missing
if not HAS_RICH:
    try:
        from colorama import init, Fore, Style as ColoramaStyle
        init(autoreset=True)
    except ImportError:
        class Fore:
            GREEN = RED = YELLOW = CYAN = MAGENTA = BLUE = WHITE = RESET = ""
        class ColoramaStyle:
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

# ─── Rich console ────────────────────────────────────────────────────────────
console = Console() if HAS_RICH else None

# File-type → (color) for LIST table
FILE_STYLES: Dict[str,  str] = {
    "folder": ("yellow"),
    "pdf":    ("bright_red"),
    "image":  ("magenta"),
    "video":  ("bright_blue"),
    "audio":  ("cyan"),
    "zip":    ("green"),
    "csv":    ("cyan"),
    "exe":    ("red"),
    "code":   ("white"),
    "text":   ("white"),
    "other":  ("white"),
}

EXT_MAP = {
    ".pdf": "pdf",
    ".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image",
    ".webp": "image", ".bmp": "image", ".svg": "image",
    ".mp4": "video", ".mkv": "video", ".avi": "video", ".mov": "video",
    ".mp3": "audio", ".wav": "audio", ".flac": "audio",
    ".zip": "zip", ".tar": "zip", ".gz": "zip", ".rar": "zip", ".7z": "zip",
    ".csv": "csv", ".xlsx": "csv", ".xls": "csv",
    ".exe": "exe", ".bin": "exe",
    ".py": "code", ".c": "code", ".cpp": "code", ".h": "code",
    ".js": "code", ".ts": "code", ".java": "code", ".go": "code",
    ".txt": "text", ".md": "text", ".log": "text", ".json": "text",
}


def _file_kind(name: str, is_dir: bool = False) -> str:
    if is_dir:
        return "folder"
    ext = os.path.splitext(name)[1].lower()
    return EXT_MAP.get(ext, "other")


def _human_size(n: int) -> str:
    if n is None or n < 0:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _color_reply_rich(reply: str) -> Text:
    code = reply[:3] if len(reply) >= 3 else ""
    t = Text(reply)
    if code.startswith("2"):
        t.stylize("bright_green")
    elif code.startswith("1") or code.startswith("3"):
        t.stylize("yellow")
    elif code.startswith("4") or code.startswith("5"):
        t.stylize("bright_red")
    else:
        t.stylize("white")
    return t


def _print_reply(reply: str):
    reply = reply.strip()
    if HAS_RICH:
        console.print(_color_reply_rich(reply))
    else:
        code = reply[:3] if len(reply) >= 3 else ""
        if code.startswith("2"):
            print(Fore.GREEN + reply + ColoramaStyle.RESET_ALL)
        elif code.startswith("1") or code.startswith("3"):
            print(Fore.YELLOW + reply + ColoramaStyle.RESET_ALL)
        elif code.startswith("4") or code.startswith("5"):
            print(Fore.RED + reply + ColoramaStyle.RESET_ALL)
        else:
            print(reply)


# ─── Progress helpers (fallback when Rich missing) ───────────────────────────
_last_progress = {}


def _print_progress_fallback(done: int, total: int, label: str = "progress"):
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
        f"\r  {Fore.GREEN}{label:8} [{bar}] {pct:3d}% ({done}/{total}){ColoramaStyle.RESET_ALL}   "
    )
    sys.stdout.flush()
    if pct >= 100:
        sys.stdout.write("\n")
        _last_progress[key] = -1


class HybridFTPClient:
    def __init__(self, host: str, port: int = 21):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(30.0)
        self.sock.connect((host, port))
        self.buf = b""
        self.mode = "passive"
        self.type_mode = "I"
        self.username = ""
        self.login_time = time.strftime("%H:%M:%S")
        self.uploads = 0
        self.downloads = 0
        self.connected_at = time.time()

        banner = self._read_reply().strip()
        _print_reply(banner)
        self._show_welcome()

    # ── UI helpers ────────────────────────────────────────────────────────────
    def _show_welcome(self):
        if not HAS_RICH:
            INNER = 58
            def box_line(text: str) -> str:
                text = text[:INNER].ljust(INNER)
                return Fore.CYAN + ColoramaStyle.BRIGHT + "║" + text + "║"
            print(Fore.CYAN + ColoramaStyle.BRIGHT + "╔" + "═" * INNER + "╗")
            print(box_line("HYBRID FTP CLIENT  •  TCP + UDP/RDT".center(INNER)))
            print(Fore.CYAN + ColoramaStyle.BRIGHT + "╠" + "═" * INNER + "╣")
            print(box_line(f"  Server : {self.host}:{self.port}"))
            print(Fore.CYAN + ColoramaStyle.BRIGHT + "╚" + "═" * INNER + "╝")
            print(Fore.YELLOW + "  Type HELP for commands  |  QUIT to exit")
            print(Fore.YELLOW + "  mode active|passive     |  TYPE A|I")
            print()
            return

        title = Text("HYBRID FTP CLIENT", style="bold bright_cyan")
        subtitle = Text("TCP  •  UDP/RDT  •  SHA-256", style="dim cyan")
        body = Table.grid(padding=(0, 2))
        body.add_column(style="bright_white", justify="right")
        body.add_column(style="white")
        body.add_row("Server", f"{self.host}:{self.port}")
        body.add_row("Status", "[bright_green]● CONNECTED[/]")
        body.add_row("Mode", self.mode.capitalize())
        body.add_row("Type", "Binary (I)" if self.type_mode == "I" else "ASCII (A)")
        body.add_row("Integrity", "SHA-256")

        panel = Panel(
            Align.center(body),
            title=title,
            subtitle=subtitle,
            border_style="bright_cyan",
            box=box.DOUBLE,
            padding=(1, 2),
        )
        console.print(panel)
        console.print(
            Text("  Type ", style="dim")
            + Text("HELP", style="bold yellow")
            + Text(" for commands  |  ", style="dim")
            + Text("QUIT", style="bold yellow")
            + Text(" to exit", style="dim")
        )
        console.print(
            Text("  mode active|passive  |  TYPE A|I  |  ABOR to abort transfer", style="dim")
        )
        console.print()

    def _show_session_info(self):
        if not HAS_RICH:
            return
        elapsed = int(time.time() - self.connected_at)
        h, rem = divmod(elapsed, 3600)
        m, s = divmod(rem, 60)
        connected_str = f"{h:02d}:{m:02d}:{s:02d}"

        t = Table(show_header=False, box=box.SIMPLE, padding=(0, 1), expand=False)
        t.add_column(style="dim", width=14)
        t.add_column(style="bright_white")
        t.add_row("User", self.username or "—")
        t.add_row("Server", f"{self.host}:{self.port}")
        t.add_row("Login Time", self.login_time)
        t.add_row("Transfer Mode", self.mode.capitalize())
        t.add_row("Data Channel", "TCP + UDP/RDT")
        t.add_row("Integrity", "SHA-256")
        t.add_row("Uploads", str(self.uploads))
        t.add_row("Downloads", str(self.downloads))
        t.add_row("Connected", connected_str)

        console.print(
            Panel(
                t,
                title="[bold bright_cyan]SESSION INFORMATION[/]",
                border_style="cyan",
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )

    def _prompt(self) -> str:
        user = self.username or "anon"
        if HAS_RICH:
            return (
                f"[bright_cyan]ftp://[/][bright_white]{user}[/]"
                f"[dim]@{self.host}[/] [bright_cyan]>[/] "
            )
        return f"ftp://{user}@{self.host} > "

    # ── Network helpers (unchanged logic) ─────────────────────────────────────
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

    # ── LIST rendering ────────────────────────────────────────────────────────
    @staticmethod
    def _parse_size_token(num_str: str, unit_str: str) -> int:
        """Convert '4.0' + 'KB' → bytes. Returns -1 on failure."""
        try:
            val = float(num_str.replace(",", ""))
        except ValueError:
            return -1
        unit = unit_str.upper().rstrip("S")  # KBs → KB
        mult = {
            "B": 1,
            "KB": 1024,
            "MB": 1024 ** 2,
            "GB": 1024 ** 3,
            "TB": 1024 ** 4,
        }.get(unit, 1)
        return int(val * mult)

    def _parse_list_line(self, ln: str) -> Optional[dict]:
        """
        Support multiple LIST formats:

        1) Custom server style (this project):
           file -rw-rw-rw- 4.0 KB CMakeLists.txt
           file -rw-rw-rw- 157.8 KB CloudVault Lưu trữ đám mây.pdf

        2) Classic Unix ls -l:
           -rw-rw-rw- 1 user group 4096 Jan 1 12:00 CMakeLists.txt

        3) NLST / bare filename
        """
        ln = ln.strip()
        if not ln:
            return None
        parts = ln.split()
        if not parts:
            return None

        # ── Format 1: "file|dir <perms> <size> <unit> <name...>" ─────────────
        if parts[0].lower() in ("file", "dir", "directory") and len(parts) >= 5:
            is_dir = parts[0].lower() in ("dir", "directory")
            perms = parts[1]
            size = self._parse_size_token(parts[2], parts[3])
            name = " ".join(parts[4:])
            return {
                "name": name,
                "size": size,
                "perms": perms,
                "is_dir": is_dir,
                "size_label": f"{parts[2]} {parts[3]}",  # keep original "4.0 KB"
            }

        # ── Format 1b: "file|dir <perms> <size_with_unit> <name...>" ─────────
        # e.g. file -rw-rw-rw- 4.0KB name.txt
        if parts[0].lower() in ("file", "dir", "directory") and len(parts) >= 4:
            is_dir = parts[0].lower() in ("dir", "directory")
            perms = parts[1]
            size_tok = parts[2]
            # try split number+unit glued together
            m = re.match(r"^([\d.,]+)\s*([KMGT]?B?S?)$", size_tok, re.I)
            if m:
                size = self._parse_size_token(m.group(1), m.group(2) or "B")
                name = " ".join(parts[3:])
                return {
                    "name": name,
                    "size": size,
                    "perms": perms,
                    "is_dir": is_dir,
                    "size_label": size_tok,
                }

        # ── Format 2: Unix ls -l (perms start with - d l) ────────────────────
        if len(parts) >= 9 and parts[0][0] in "-dl":
            perms = parts[0]
            is_dir = perms.startswith("d")
            size = -1
            try:
                size = int(parts[4])
            except ValueError:
                pass
            name = " ".join(parts[8:])
            return {
                "name": name,
                "size": size,
                "perms": perms,
                "is_dir": is_dir,
                "size_label": None,
            }

        # ── Format 3: bare name (NLST) ───────────────────────────────────────
        name = ln
        return {
            "name": name,
            "size": -1,
            "perms": "—",
            "is_dir": name.endswith("/"),
            "size_label": None,
        }

    def _render_listing(self, raw: bytes):
        text = raw.decode("utf-8", errors="ignore").strip()
        if not text:
            if HAS_RICH:
                console.print("[dim](empty directory)[/]")
            else:
                print("  (empty directory)")
            return

        lines = [ln for ln in text.splitlines() if ln.strip()]
        entries = []
        for ln in lines:
            e = self._parse_list_line(ln)
            if e:
                entries.append(e)

        if not HAS_RICH:
            for e in entries:
                print(f"  {e['name']}")
            return

        table = Table(
            title="[bold]Directory Listing[/]",
            box=box.ROUNDED,
            border_style="cyan",
            header_style="bold bright_cyan",
            show_lines=False,
            pad_edge=False,
        )
        table.add_column("#", style="dim", width=4, justify="right")
        table.add_column("Name", style="bright_white", min_width=28, overflow="fold")
        table.add_column("Type", style="dim", width=8)
        table.add_column("Size", justify="right", width=10)
        table.add_column("Permission", style="dim", width=12)

        for i, e in enumerate(entries, 1):
            kind = _file_kind(e["name"].rstrip("/"), e["is_dir"])
            icon, color = FILE_STYLES.get(kind, FILE_STYLES["other"])
            name_cell = f"[{color}]{icon}  {e['name']}[/]"
            type_label = "DIR" if e["is_dir"] else (kind.upper() if kind != "other" else "FILE")
            if e.get("size_label"):
                size_str = e["size_label"]
            elif e["size"] >= 0:
                size_str = _human_size(e["size"])
            else:
                size_str = "—"
            table.add_row(str(i), name_cell, type_label, size_str, e["perms"])

        console.print(table)
        console.print(f"[dim]  {len(entries)} item(s)[/]")

    # ── Integrity panel ───────────────────────────────────────────────────────
    def _compare_hash(self, local_hash: str, remote_hash_reply: str):
        if HAS_RICH:
            console.print(_color_reply_rich(remote_hash_reply.strip()))
        else:
            _print_reply(remote_hash_reply)

        upper = remote_hash_reply.upper()
        if "SHA256" in upper or "MD5" in upper:
            remote_hash = remote_hash_reply.strip().split()[-1]
            matched = remote_hash.lower() == local_hash.lower()

            if HAS_RICH:
                status = (
                    Text("✓ VERIFIED", style="bold bright_green")
                    if matched
                    else Text("✗ INTEGRITY MISMATCH", style="bold bright_red")
                )
                body = Table.grid(padding=(0, 2))
                body.add_column(style="dim", width=14)
                body.add_column()
                body.add_row("Algorithm", "SHA-256")
                body.add_row("Local Hash", f"[magenta]{local_hash[:20]}…[/]")
                body.add_row("Server Hash", f"[magenta]{remote_hash[:20]}…[/]")
                body.add_row("Status", status)
                if matched:
                    body.add_row("", "[dim]No corruption detected.[/]")
                else:
                    body.add_row("Local", local_hash)
                    body.add_row("Remote", remote_hash)

                console.print(
                    Panel(
                        body,
                        title="[bold]Integrity Verification[/]",
                        border_style="green" if matched else "red",
                        box=box.ROUNDED,
                        padding=(0, 1),
                    )
                )
            else:
                if matched:
                    print(
                        Fore.GREEN
                        + ColoramaStyle.BRIGHT
                        + "  ✓ Integrity verified (SHA-256 matched)"
                        + ColoramaStyle.RESET_ALL
                    )
                else:
                    print(
                        Fore.RED
                        + ColoramaStyle.BRIGHT
                        + "  ✗ INTEGRITY MISMATCH!"
                        + ColoramaStyle.RESET_ALL
                    )
                    print(f"    local : {local_hash}")
                    print(f"    remote: {remote_hash}")
        else:
            if HAS_RICH:
                console.print("[dim]  (Server did not return a hash)[/]")
            else:
                print("  (Server did not return a hash)")

    # ── Data transfer ─────────────────────────────────────────────────────────
    def execute_data_cmd(self, line: str):
        """Transfer in background thread so user can type ABOR / Ctrl+C."""
        parts = line.strip().split(maxsplit=1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd in ("STOR", "APPE", "STOU"):
            if not arg or not os.path.isfile(arg):
                if HAS_RICH:
                    console.print(f"[bright_red]  ! Local file not found: {arg}[/]")
                else:
                    print(f"  ! Local file not found: {arg}")
                return

        try:
            udp, peer_hint = self._open_data_channel()
        except Exception as e:
            if HAS_RICH:
                console.print(f"[bright_red]  ! Cannot open data channel: {e}[/]")
            else:
                print(f"  ! Cannot open data channel: {e}")
            return

        reply150 = self.send_cmd_raw(line)
        _print_reply(reply150)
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
            "bytes": 0,
            "elapsed": 0.0,
        }
        type_mode = self.type_mode
        start_ts = time.time()

        # Rich progress (shared)
        progress = None
        task_id = None
        if HAS_RICH:
            progress = Progress(
                SpinnerColumn(style="bright_cyan"),
                TextColumn("[bold bright_cyan]{task.description}"),
                BarColumn(bar_width=32, complete_style="bright_green", finished_style="bright_green", pulse_style="cyan"),
                TextColumn("[bright_white]{task.percentage:>3.0f}%"),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                console=console,
                transient=False,
            )

        def worker():
            nonlocal task_id
            try:
                peer = self._handshake(udp, peer_hint)

                if cmd in ("LIST", "NLST"):
                    receiver = SRReceiver(udp, max_window=16)
                    data = receiver.recv(abort_event=abort_event)
                    result["data"] = data
                    result["transfer_ok"] = True

                elif cmd == "RETR":
                    # We don't know total size in advance from pure FTP, so use indeterminate or estimate
                    receiver = SRReceiver(udp, max_window=16)

                    def on_progress(done: int, total: int):
                        result["bytes"] = done
                        if progress and task_id is not None:
                            # total may be unknown; Rich handles total=None
                            if total and total > 0:
                                progress.update(task_id, completed=done, total=total)
                            else:
                                progress.update(task_id, completed=done)

                    if progress:
                        progress.start()
                        task_id = progress.add_task(
                            f"Downloading [bright_white]{arg or 'file'}[/]",
                            total=None,
                        )

                    data = receiver.recv(
                        progress_cb=on_progress if progress else (
                            lambda d, t: _print_progress_fallback(d, t, "download")
                        ),
                        abort_event=abort_event,
                    )
                    if progress:
                        if data is not None:
                            progress.update(task_id, completed=len(data), total=len(data))
                        progress.stop()

                    if type_mode == "A" and data is not None:
                        data = from_net_ascii(data)
                    local_name = arg or "downloaded_file"
                    with open(local_name, "wb") as f:
                        f.write(data)
                    result["data"] = data
                    result["transfer_ok"] = True
                    result["remote_name"] = arg
                    result["bytes"] = len(data) if data else 0

                elif cmd in ("STOR", "APPE", "STOU"):
                    with open(arg, "rb") as f:
                        data = f.read()
                    if type_mode == "A":
                        data = to_net_ascii(data)
                    total = len(data)
                    result["bytes"] = total

                    def on_progress(done: int, total_: int):
                        if progress and task_id is not None:
                            progress.update(task_id, completed=done, total=total_)

                    if progress:
                        progress.start()
                        task_id = progress.add_task(
                            f"Uploading [bright_white]{os.path.basename(arg)}[/]",
                            total=total,
                        )

                    sender = SRSender(udp, peer, max_window=16)
                    sender.send(
                        data,
                        progress_cb=on_progress if progress else (
                            lambda d, t: _print_progress_fallback(d, t, "upload")
                        ),
                        abort_event=abort_event,
                    )
                    if progress:
                        progress.update(task_id, completed=total, total=total)
                        progress.stop()

                    result["data"] = data
                    result["transfer_ok"] = True
                    result["remote_name"] = os.path.basename(arg)

            except TransferAborted:
                result["aborted"] = True
                if progress:
                    try:
                        progress.stop()
                    except Exception:
                        pass
            except HandshakeError as e:
                result["error"] = f"handshake: {e}"
                if progress:
                    try:
                        progress.stop()
                    except Exception:
                        pass
            except Exception as e:
                result["error"] = str(e)
                if progress:
                    try:
                        progress.stop()
                    except Exception:
                        pass
            finally:
                result["elapsed"] = time.time() - start_ts
                try:
                    udp.close()
                except Exception:
                    pass

        t = threading.Thread(target=worker, daemon=True)
        t.start()

        if HAS_RICH:
            console.print(
                "[yellow]  (Type [bold]ABOR[/] + Enter, or Ctrl+C, to abort transfer)[/]"
            )
        else:
            print(
                Fore.YELLOW
                + "  (Type ABOR + Enter, or Ctrl+C, to abort transfer)"
                + ColoramaStyle.RESET_ALL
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
                    if HAS_RICH:
                        console.print("[yellow]  → ABOR sent[/]")
                    else:
                        print("  -> ABOR sent")
                    break
        except KeyboardInterrupt:
            abor_sent = True
            abort_event.set()
            try:
                self.sock.sendall(b"ABOR\r\n")
            except Exception:
                pass
            if HAS_RICH:
                console.print("\n[yellow]  → ABOR sent (Ctrl+C)[/]")
            else:
                print("\n  -> ABOR sent (Ctrl+C)")

        t.join(timeout=30.0)

        # Drain final replies
        try:
            self.sock.settimeout(2.0)
            while True:
                try:
                    reply = self._read_reply()
                    _print_reply(reply)
                    code = reply[:3] if len(reply) >= 3 else ""
                    if code and code[0] in ("2", "4", "5"):
                        if code == "426":
                            try:
                                reply2 = self._read_reply()
                                _print_reply(reply2)
                            except Exception:
                                pass
                        break
                except Exception:
                    break
        finally:
            self.sock.settimeout(30.0)

        if result["aborted"] or abor_sent:
            if HAS_RICH:
                console.print("[bright_red]  ! Transfer aborted[/]")
            else:
                print("  ! Transfer aborted")
            return

        if result["error"]:
            msg = result["error"]
            if "handshake" in str(msg):
                if HAS_RICH:
                    console.print(f"[bright_red]  ! Handshake failed: {msg}[/]")
                else:
                    print(f"  ! Handshake failed: {msg}")
            else:
                if HAS_RICH:
                    console.print(f"[bright_red]  ! Data transfer error: {msg}[/]")
                else:
                    print(f"  ! Data transfer error: {msg}")
            return

        # LIST / NLST
        if cmd in ("LIST", "NLST") and result["data"] is not None:
            self._render_listing(result["data"])
            return

        # Transfer summary + integrity
        if (
            result["transfer_ok"]
            and cmd in ("RETR", "STOR", "APPE", "STOU")
            and result["data"] is not None
        ):
            elapsed = max(result["elapsed"], 0.001)
            speed = result["bytes"] / elapsed
            if cmd == "RETR":
                self.downloads += 1
                action = "Download"
            else:
                self.uploads += 1
                action = "Upload"

            if HAS_RICH:
                summary = Table.grid(padding=(0, 2))
                summary.add_column(style="dim", width=12)
                summary.add_column(style="bright_white")
                summary.add_row("File", result["remote_name"])
                summary.add_row("Size", _human_size(result["bytes"]))
                summary.add_row("Protocol", "UDP/RDT")
                summary.add_row("Checksum", "SHA-256")
                summary.add_row("Speed", f"{_human_size(int(speed))}/s")
                summary.add_row("Time", f"{elapsed:.2f} s")
                console.print(
                    Panel(
                        summary,
                        title=f"[bold bright_green]✓ {action} completed successfully[/]",
                        border_style="bright_green",
                        box=box.ROUNDED,
                        padding=(0, 1),
                    )
                )
            else:
                print(f"  ✓ {action} completed  ({_human_size(result['bytes'])} in {elapsed:.2f}s)")

            local_hash = hashlib.sha256(result["data"]).hexdigest()
            try:
                remote_hash_reply = self.send_cmd(f"HASH {result['remote_name']}")
                self._compare_hash(local_hash, remote_hash_reply)
            except Exception as e:
                if HAS_RICH:
                    console.print(f"[yellow]  ! Hash check failed: {e}[/]")
                else:
                    print(f"  ! Hash check failed: {e}")

    # ── Help ──────────────────────────────────────────────────────────────────
    def show_help(self):
        if not HAS_RICH:
            print("""
Available Commands
  USER <user>   PASS <pass>   QUIT
  LIST  NLST  RETR <file>  STOR <file>  DELE <file>
  MKD  RMD  PWD  CWD  PASV  PORT
  TYPE A|I   mode active|passive   HASH <file>
  HELP  ABOR
""")
            return

        table = Table(
            title="[bold bright_cyan]Available Commands[/]",
            box=box.ROUNDED,
            border_style="cyan",
            show_header=True,
            header_style="bold",
            padding=(0, 1),
        )
        table.add_column("Category", style="bright_cyan", width=16)
        table.add_column("Commands", style="white")

        table.add_row(
            "Authentication",
            "USER <username>   PASS <password>   QUIT",
        )
        table.add_row(
            "File Operations",
            "LIST   NLST   RETR <file>   STOR <file>\n"
            "APPE <file>   DELE <file>   MKD <dir>\n"
            "RMD <dir>   PWD   CWD <dir>   HASH <file>",
        )
        table.add_row(
            "Connection",
            "PASV   PORT   mode active|passive   TYPE A|I",
        )
        table.add_row(
            "Transfer Control",
            "ABOR   (or Ctrl+C while transferring)",
        )
        table.add_row(
            "Utilities",
            "HELP   STATUS   CLS",
        )
        console.print(table)

    def show_status(self):
        self._show_session_info()


DATA_COMMANDS = {"LIST", "NLST", "RETR", "STOR", "APPE", "STOU"}


def repl(host: str, port: int):
    client = HybridFTPClient(host, port)

    while True:
        try:
            if HAS_RICH:
                line = console.input(client._prompt()).strip()
            else:
                line = input(
                    Fore.CYAN + ColoramaStyle.BRIGHT + "FTP" + Fore.WHITE + "> " + ColoramaStyle.RESET_ALL
                ).strip()
        except (EOFError, KeyboardInterrupt):
            if HAS_RICH:
                console.print()
            else:
                print()
            break

        if not line:
            continue

        parts = line.split(maxsplit=1)
        cmd_upper = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        # Track USER for nicer prompt
        if cmd_upper == "USER" and arg:
            client.username = arg.strip()
            client.login_time = time.strftime("%H:%M:%S")

        if cmd_upper == "QUIT" or cmd_upper == "EXIT":
            try:
                client._drain_replies()
                _print_reply(client.send_cmd_raw("QUIT"))
            except Exception:
                pass
            break

        if cmd_upper == "CLS" or cmd_upper == "CLEAR":
            if HAS_RICH:
                console.clear()
            else:
                os.system("cls" if os.name == "nt" else "clear")
            client._show_welcome()
            continue

        if cmd_upper == "HELP" or cmd_upper == "?":
            # Prefer local help, still forward to server if wanted
            client.show_help()
            continue

        if cmd_upper == "STATUS" or cmd_upper == "SESSION":
            client.show_status()
            continue

        if cmd_upper == "MODE" and arg.lower() in ("active", "passive"):
            client.mode = arg.lower()
            if HAS_RICH:
                console.print(f"[bright_green]  → data-channel mode = {client.mode}[/]")
            else:
                print(f"  -> data-channel mode = {client.mode}")
            continue

        if cmd_upper == "MODE":
            _print_reply(client.send_cmd_raw(line))
            continue

        if cmd_upper == "PORT":
            client.mode = "active"
            if HAS_RICH:
                console.print("[bright_green]200 Switching to Active mode.[/]")
                console.print("[dim] (Client sends real PORT automatically on next data command)[/]")
            else:
                print("200 Switching to Active mode.")
                print(" (Client sends real PORT automatically on next data command)")
            continue

        if cmd_upper == "TYPE":
            t = arg.upper().strip()
            if t in ("A", "I"):
                client.type_mode = t
            _print_reply(client.send_cmd_raw(line))
            continue

        if cmd_upper in DATA_COMMANDS:
            client.execute_data_cmd(line)
        else:
            client.sock.sendall((line.strip() + "\r\n").encode())
            if cmd_upper in ("STAT",):
                _print_reply(client._read_multiline())
            else:
                _print_reply(client._read_reply())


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
        if HAS_RICH:
            console.print(f"[bright_red]Cannot connect to {host}:{port}[/]")
            console.print("[yellow]Make sure the server is running.[/]")
        else:
            print(f"Cannot connect to {host}:{port}")
            print("Make sure the server is running.")
    except Exception as e:
        if HAS_RICH:
            console.print(f"[bright_red]Fatal error: {e}[/]")
        else:
            print(f"Fatal error: {e}")
