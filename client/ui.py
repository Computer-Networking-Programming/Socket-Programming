"""
client/ui.py
Tất cả logic hiển thị (Rich + fallback colorama) của FTP Client.

[THAY ĐỔI] Tách từ client.py ra module riêng để client.py chỉ giữ logic mạng.
  - _print_reply()
  - _print_progress_fallback()
  - Render directory listing
  - Render integrity panel
  - Render transfer summary
  - Welcome panel / Session info / Help table
"""
import os
import re
import sys
import time
from typing import Dict, Optional, Tuple

# ── Rich (optional) ───────────────────────────────────────────────────────────
try:
    from rich.console import Console #type: ignore
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import (
        BarColumn, DownloadColumn, Progress, SpinnerColumn,
        TextColumn, TimeRemainingColumn, TransferSpeedColumn,
    )
    from rich.text import Text
    from rich.align import Align
    from rich import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    Console = Panel = Table = Progress = Text = Align = box = None  # type: ignore

# ── Fallback colorama ─────────────────────────────────────────────────────────
if not HAS_RICH:
    try:
        from colorama import Fore, Style as CStyle, init as cinit
        cinit(autoreset=True)
    except ImportError:
        class Fore:          # type: ignore
            GREEN = RED = YELLOW = CYAN = MAGENTA = BLUE = WHITE = RESET = ""
        class CStyle:        # type: ignore
            BRIGHT = RESET_ALL = ""

# force_terminal=True: luôn dùng ANSI dù output bị redirect
# width=None: tự lấy chiều rộng terminal hiện tại (co giãn khi resize)
console: Optional["Console"] = (
    Console(force_terminal=True, soft_wrap=True) if HAS_RICH else None
)  # type: ignore


def _panel_width() -> int:
    """Chiều rộng panel an toàn theo terminal (tối thiểu 40, tối đa 72)."""
    if not HAS_RICH or console is None:
        return 58
    try:
        w = console.width or 80
    except Exception:
        w = 80
    return max(40, min(w - 2, 72))

# ── File-type metadata ────────────────────────────────────────────────────────
FILE_STYLES: Dict[str, Tuple[str, str]] = {
    "folder": ("[DIR]",  "yellow"),
    "pdf":    ("[PDF]",  "bright_red"),
    "image":  ("[IMG]",  "magenta"),
    "video":  ("[VID]",  "bright_blue"),
    "audio":  ("[AUD]",  "cyan"),
    "zip":    ("[ZIP]",  "green"),
    "csv":    ("[CSV]",  "cyan"),
    "exe":    ("[BIN]",  "red"),
    "code":   ("[SRC]",  "white"),
    "text":   ("[TXT]",  "white"),
    "other":  ("[FILE]", "white"),
}

EXT_MAP: Dict[str, str] = {
    ".pdf":  "pdf",
    ".png":  "image", ".jpg":  "image", ".jpeg": "image",
    ".gif":  "image", ".webp": "image", ".bmp":  "image", ".svg": "image",
    ".mp4":  "video", ".mkv":  "video", ".avi":  "video", ".mov": "video",
    ".mp3":  "audio", ".wav":  "audio", ".flac": "audio",
    ".zip":  "zip",   ".tar":  "zip",   ".gz":   "zip",   ".rar": "zip", ".7z": "zip",
    ".csv":  "csv",   ".xlsx": "csv",   ".xls":  "csv",
    ".exe":  "exe",   ".bin":  "exe",
    ".py":   "code",  ".c":    "code",  ".cpp":  "code",  ".h":   "code",
    ".js":   "code",  ".ts":   "code",  ".java": "code",  ".go":  "code",
    ".txt":  "text",  ".md":   "text",  ".log":  "text",  ".json":"text",
}


# ── Helpers ───────────────────────────────────────────────────────────────────
def file_kind(name: str, is_dir: bool = False) -> str:
    if is_dir:
        return "folder"
    return EXT_MAP.get(os.path.splitext(name)[1].lower(), "other")


def human_size(n: int) -> str:
    if n is None or n < 0:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


# ── Reply printing ─────────────────────────────────────────────────────────────
def color_reply_rich(reply: str) -> "Text":
    code = reply[:3] if len(reply) >= 3 else ""
    t = Text(reply)
    if code.startswith("2"):       t.stylize("bright_green")
    elif code[0:1] in ("1", "3"): t.stylize("yellow")
    elif code[0:1] in ("4", "5"): t.stylize("bright_red")
    else:                          t.stylize("white")
    return t


def print_reply(reply: str):
    """In reply FTP có màu tương ứng mã status."""
    reply = reply.strip()
    if HAS_RICH:
        console.print(color_reply_rich(reply))
    else:
        code = reply[:3] if len(reply) >= 3 else ""
        if code.startswith("2"):       print(Fore.GREEN  + reply + CStyle.RESET_ALL)
        elif code[0:1] in ("1", "3"): print(Fore.YELLOW + reply + CStyle.RESET_ALL)
        elif code[0:1] in ("4", "5"): print(Fore.RED    + reply + CStyle.RESET_ALL)
        else:                          print(reply)


# ── Progress fallback ──────────────────────────────────────────────────────────
_last_pct: Dict[str, int] = {}


def print_progress_fallback(done: int, total: int, label: str = "progress"):
    """Thanh tiến trình ASCII khi không có Rich."""
    total = max(total or 1, done, 1)
    pct   = min(100, int(done * 100 / total))
    if _last_pct.get(label) == pct and pct < 100:
        return
    _last_pct[label] = pct
    bar     = "█" * int(30 * pct / 100) + "░" * (30 - int(30 * pct / 100))
    sys.stdout.write(f"\r  {Fore.GREEN}{label:8} [{bar}] {pct:3d}%{CStyle.RESET_ALL}   ")
    sys.stdout.flush()
    if pct >= 100:
        sys.stdout.write("\n")
        _last_pct[label] = -1


# ── Rich Progress factory ──────────────────────────────────────────────────────
def make_progress() -> Optional["Progress"]:
    """Tạo Rich Progress bar (trả về None nếu không có Rich)."""
    if not HAS_RICH:
        return None
    return Progress(
        SpinnerColumn(style="bright_cyan"),
        TextColumn("[bold bright_cyan]{task.description}"),
        BarColumn(bar_width=32, complete_style="bright_green",
                  finished_style="bright_green", pulse_style="cyan"),
        TextColumn("[bright_white]{task.percentage:>3.0f}%"),
        DownloadColumn(),
        TransferSpeedColumn(),
        TimeRemainingColumn(),
        console=console,
        transient=False,
    )


# ── Directory listing ──────────────────────────────────────────────────────────
def _parse_size_token(num_str: str, unit_str: str) -> int:
    """Chuyển đổi "4.0" + "KB" → bytes. Trả về -1 nếu lỗi."""
    try:
        val = float(num_str.replace(",", ""))
    except ValueError:
        return -1
    unit = unit_str.upper().rstrip("S")
    mult = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}.get(unit, 1)
    return int(val * mult)


def parse_list_line(ln: str) -> Optional[dict]:
    """
    Phân tích một dòng LIST với nhiều format khác nhau:
      1) Custom server: "file -rw-rw-rw- 4.0 KB name.txt"
      2) Unix ls -l:   "-rw-rw-rw- 1 user group 4096 Jan 1 12:00 name"
      3) NLST bare:    "name.txt"
    """
    ln    = ln.strip()
    parts = ln.split()
    if not parts:
        return None

    # Format 1a: file/dir <perms> <size> <unit> <name...>
    if parts[0].lower() in ("file", "dir", "directory") and len(parts) >= 5:
        is_dir = parts[0].lower() != "file"
        size   = _parse_size_token(parts[2], parts[3])
        return {"name": " ".join(parts[4:]), "size": size, "perms": parts[1],
                "is_dir": is_dir, "size_label": f"{parts[2]} {parts[3]}"}

    # Format 1b: file/dir <perms> <sizeUNIT> <name...>
    if parts[0].lower() in ("file", "dir", "directory") and len(parts) >= 4:
        m = re.match(r"^([\d.,]+)\s*([KMGT]?B?S?)$", parts[2], re.I)
        if m:
            size = _parse_size_token(m.group(1), m.group(2) or "B")
            return {"name": " ".join(parts[3:]), "size": size, "perms": parts[1],
                    "is_dir": parts[0].lower() != "file", "size_label": parts[2]}

    # Format 2: Unix ls -l
    if len(parts) >= 9 and parts[0][0] in "-dl":
        size = int(parts[4]) if parts[4].isdigit() else -1
        return {"name": " ".join(parts[8:]), "size": size, "perms": parts[0],
                "is_dir": parts[0].startswith("d"), "size_label": None}

    # Format 3: bare filename
    return {"name": ln, "size": -1, "perms": "—",
            "is_dir": ln.endswith("/"), "size_label": None}


def render_listing(raw: bytes):
    """Hiển thị danh sách thư mục (Rich table hoặc plain text)."""
    text    = raw.decode("utf-8", errors="ignore").strip()
    entries = [e for ln in text.splitlines() if (e := parse_list_line(ln))]

    if not entries:
        msg = "(empty directory)"
        if HAS_RICH: console.print(f"[dim]{msg}[/]")
        else:        print(f"  {msg}")
        return

    if not HAS_RICH:
        for e in entries:
            print(f"  {e['name']}")
        return

    table = Table(title="[bold]Directory Listing[/]", box=box.ROUNDED,
                  border_style="cyan", header_style="bold bright_cyan",
                  show_lines=False, pad_edge=False)
    table.add_column("No.",        style="dim",          width =4,  justify="right")
    table.add_column("Name",       style="bright_white", ratio = 1, overflow="fold")
    table.add_column("Type",       style="dim",          width = 8)
    table.add_column("Size",                             width = 10, justify="right")
    table.add_column("Permission", style="dim",          width =12)

    for i, e in enumerate(entries, 1):
        kind           = file_kind(e["name"].rstrip("/"), e["is_dir"])
        icon, color    = FILE_STYLES.get(kind, FILE_STYLES["other"])
        type_label     = "DIR" if e["is_dir"] else kind.upper()
        size_str       = e.get("size_label") or (human_size(e["size"]) if e["size"] >= 0 else "—")
        table.add_row(str(i), f"[{color}]{icon}  {e['name']}[/]",
                      type_label, size_str, e["perms"])

    console.print(table)
    console.print(f"[dim]  {len(entries)} item(s)[/]")


# ── Integrity panel ────────────────────────────────────────────────────────────
def show_integrity(local_hash: str, remote_reply: str):
    """So sánh hash local/remote và hiển thị kết quả."""
    print_reply(remote_reply.strip())
    upper = remote_reply.upper()
    if "SHA256" not in upper and "MD5" not in upper:
        msg = "  (Server did not return a hash)"
        if HAS_RICH: console.print(f"[dim]{msg}[/]")
        else:        print(msg)
        return

    remote_hash = remote_reply.strip().split()[-1]
    matched     = remote_hash.lower() == local_hash.lower()

    if not HAS_RICH:
        if matched:
            print(Fore.GREEN + CStyle.BRIGHT + "  ✓ Integrity verified (SHA-256 matched)" + CStyle.RESET_ALL)
        else:
            print(Fore.RED + CStyle.BRIGHT + "  ✗ INTEGRITY MISMATCH!" + CStyle.RESET_ALL)
            print(f"    local : {local_hash}")
            print(f"    remote: {remote_hash}")
        return

    status = (Text("✓ VERIFIED", style="bold bright_green")
              if matched else Text("✗ INTEGRITY MISMATCH", style="bold bright_red"))
    body = Table.grid(padding=(0, 2))
    body.add_column(style="dim", width=14)
    body.add_column()
    body.add_row("Algorithm",   "SHA-256")
    body.add_row("Local Hash",  f"[magenta]{local_hash[:20]}…[/]")
    body.add_row("Server Hash", f"[magenta]{remote_hash[:20]}…[/]")
    body.add_row("Status",      status)
    if not matched:
        body.add_row("Local",  local_hash)
        body.add_row("Remote", remote_hash)
    console.print(Panel(body, title="[bold]Integrity Verification[/]",
                        border_style="green" if matched else "red",
                        box=box.ROUNDED, padding=(0, 1),
                        width = _panel_width(), expand=False))


# ── Transfer summary ───────────────────────────────────────────────────────────
def show_transfer_summary(action: str, filename: str, nbytes: int, elapsed: float):
    """Panel tóm tắt sau khi upload/download xong."""
    speed = nbytes / max(elapsed, 0.001)
    if not HAS_RICH:
        print(f"  ✓ {action} completed  ({human_size(nbytes)} in {elapsed:.2f}s)")
        return
    summary = Table.grid(padding=(0, 2))
    summary.add_column(style="dim",          width=12)
    summary.add_column(style="bright_white")
    summary.add_row("File",     filename)
    summary.add_row("Size",     human_size(nbytes))
    summary.add_row("Protocol", "UDP/RDT")
    summary.add_row("Checksum", "SHA-256")
    summary.add_row("Speed",    f"{human_size(int(speed))}/s")
    summary.add_row("Time",     f"{elapsed:.2f} s")
    console.print(Panel(summary,
                        title=f"[bold bright_green]✓ {action} completed successfully[/]",
                        border_style="bright_green", box=box.ROUNDED, padding=(0, 1),
                        width = _panel_width(), expand = False))


# ── Welcome / Session / Help ───────────────────────────────────────────────────
# def show_welcome(host: str, port: int, mode: str, type_mode: str):
#     """Banner chào mừng khi kết nối thành công."""
#     if not HAS_RICH:
#         W = 58
#         def row(t): return Fore.CYAN + CStyle.BRIGHT + "║" + t[:W].ljust(W) + "║"
#         print(Fore.CYAN + CStyle.BRIGHT + "╔" + "═" * W + "╗")
#         print(row("HYBRID FTP CLIENT  •  TCP + UDP/RDT".center(W)))
#         print(Fore.CYAN + CStyle.BRIGHT + "╠" + "═" * W + "╣")
#         print(row(f"  Server : {host}:{port}"))
#         print(Fore.CYAN + CStyle.BRIGHT + "╚" + "═" * W + "╝")
#         print(Fore.YELLOW + "  Type HELP for commands  |  QUIT to exit")
#         print()
#         return

#     body = Table.grid(padding=(0, 2))
#     body.add_column(style="bright_white", justify="right")
#     body.add_column(style="white")
#     body.add_row("Server",    f"{host}:{port}")
#     body.add_row("Status",    "[bright_green]● CONNECTED[/]")
#     body.add_row("Mode",      mode.capitalize())
#     body.add_row("Type",      "Binary (I)" if type_mode == "I" else "ASCII (A)")
#     body.add_row("Integrity", "SHA-256")
#     console.print(Panel(Align.center(body),
#                         title=Text("HYBRID FTP CLIENT", style="bold bright_cyan"),
#                         subtitle=Text("TCP  •  UDP/RDT  •  SHA-256", style="dim cyan"),
#                         border_style="bright_cyan", box=box.DOUBLE, padding=(1, 2)))
#     console.print(Text("  Type ", style="dim") + Text("HELP", style="bold yellow")
#                   + Text(" for commands  |  ", style="dim")
#                   + Text("QUIT", style="bold yellow") + Text(" to exit", style="dim"))
#     console.print()

def show_welcome(host: str, port: int, mode: str, type_mode: str):
    """Banner chào mừng khi kết nối thành công — khung luôn thẳng theo terminal."""
    if not HAS_RICH:
        # Fallback ASCII: luôn căn theo W cố định, không lệch
        W = 58
        def row(t: str) -> str:
            return Fore.CYAN + CStyle.BRIGHT + "|" + t[:W].ljust(W) + "|"
        line = "+" + "-" * W + "+"
        print(Fore.CYAN + CStyle.BRIGHT + line)
        print(row("HYBRID FTP CLIENT  -  TCP + UDP/RDT".center(W)))
        print(Fore.CYAN + CStyle.BRIGHT + line)
        print(row(f"  Server : {host}:{port}"))
        print(row(f"  Status : CONNECTED"))
        print(row(f"  Mode   : {mode.capitalize()}"))
        print(row(f"  Type   : {'Binary (I)' if type_mode == 'I' else 'ASCII (A)'}"))
        print(row(f"  Hash   : SHA-256"))
        print(Fore.CYAN + CStyle.BRIGHT + line)
        print(Fore.YELLOW + "  Type HELP for commands  |  QUIT to exit")
        print()
        return

    # Rich: width theo terminal, box.ROUNDED ổn định trên Windows CMD
    w = _panel_width()

    body = Table.grid(padding=(0, 2), expand=True)
    body.add_column(style="bright_white", justify="right", width=12)
    body.add_column(style="white", ratio=1)
    body.add_row("Server",    f"[bold]{host}:{port}[/]")
    body.add_row("Status",    "[bright_green]● CONNECTED[/]")
    body.add_row("Mode",      mode.capitalize())
    body.add_row("Type",      "Binary (I)" if type_mode == "I" else "ASCII (A)")
    body.add_row("Integrity", "SHA-256")

    console.print(Panel(
        body,
        title="[bold bright_cyan]HYBRID FTP CLIENT[/]",
        subtitle="[dim cyan]TCP  •  UDP/RDT  •  SHA-256[/]",
        border_style="bright_cyan",
        box=box.ROUNDED,          # ROUNDED ít vỡ hơn DOUBLE trên CMD
        padding=(1, 2),
        width=w,                  # cố định theo terminal hiện tại
        expand=False,
    ))
    console.print(
        Text("  Type ", style="dim")
        + Text("HELP", style="bold yellow")
        + Text(" for commands  |  ", style="dim")
        + Text("QUIT", style="bold yellow")
        + Text(" to exit", style="dim")
    )
    console.print()


def show_session(username: str, host: str, port: int, login_time: str,
                 mode: str, uploads: int, downloads: int, connected_at: float):
    """Panel thông tin phiên làm việc (STATUS command)."""
    if not HAS_RICH:
        return
    elapsed = int(time.time() - connected_at)
    h, r    = divmod(elapsed, 3600)
    m, s    = divmod(r, 60)
    t = Table(show_header=False, box=box.SIMPLE, padding=(0, 1))
    t.add_column(style="dim",          width=14)
    t.add_column(style="bright_white")
    t.add_row("User",          username or "—")
    t.add_row("Server",        f"{host}:{port}")
    t.add_row("Login Time",    login_time)
    t.add_row("Transfer Mode", mode.capitalize())
    t.add_row("Data Channel",  "TCP + UDP/RDT")
    t.add_row("Integrity",     "SHA-256")
    t.add_row("Uploads",       str(uploads))
    t.add_row("Downloads",     str(downloads))
    t.add_row("Connected",     f"{h:02d}:{m:02d}:{s:02d}")
    console.print(Panel(t, title="[bold bright_cyan]SESSION INFORMATION[/]",
                        border_style="cyan", box=box.ROUNDED, padding=(0, 1),
                        width=_panel_width(), expand=False))


def show_help():
    """Hiển thị bảng lệnh."""
    if not HAS_RICH:
        print("""
Available Commands
  USER <user>   PASS <pass>   QUIT
  LIST  NLST  RETR <file>  STOR <file>  DELE <file>
  MKD  RMD  PWD  CWD  PASV  PORT
  TYPE A|I   mode active|passive   HASH <file>
  HELP  ABOR  STATUS  CLS
""")
        return

    table = Table(title="[bold bright_cyan]Available Commands[/]",
                  box=box.ROUNDED, border_style="cyan",
                  header_style="bold", padding=(0, 1))
    table.add_column("Category",  style="bright_cyan", width=16)
    table.add_column("Commands",  style="white")
    table.add_row("Authentication",  "USER <username>   PASS <password>   QUIT")
    table.add_row("File Operations", "LIST   NLST   RETR <file>   STOR <file>\n"
                                     "APPE <file>   DELE <file>   MKD <dir>\n"
                                     "RMD <dir>   PWD   CWD <dir>   HASH <file>")
    table.add_row("Connection",      "PASV   PORT   mode active|passive   TYPE A|I")
    table.add_row("Transfer Ctrl",   "ABOR   (or Ctrl+C while transferring)")
    table.add_row("Utilities",       "HELP   STATUS   CLS")
    console.print(table)
