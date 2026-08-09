"""
common/utils.py
Tiện ích dùng chung: hashing, sandbox path, MDTM, chuyển đổi ASCII TYPE.

[GIỮ NGUYÊN] Toàn bộ logic – chỉ thêm docstring chi tiết hơn.
"""
import hashlib
import logging
import os
import time


def file_hash(path: str, algo: str = "sha256", chunk_size: int = 65536) -> str:
    """Tính hash của file trên đĩa theo từng chunk (tránh load toàn bộ vào RAM)."""
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def bytes_hash(data: bytes, algo: str = "sha256") -> str:
    """Tính hash của bytes đã có trong bộ nhớ."""
    return hashlib.new(algo, data).hexdigest()


def safe_join(root: str, cwd: str, user_path: str) -> str:
    """
    Resolve đường dẫn client trong giới hạn server root.

    Raises PermissionError nếu path thoát ra ngoài root (path traversal).
    """
    root = os.path.abspath(root)
    if not user_path:
        return os.path.abspath(os.path.join(root, cwd.lstrip("/")))
    if user_path.startswith("/"):
        candidate = os.path.abspath(os.path.join(root, user_path.lstrip("/")))
    else:
        candidate = os.path.abspath(os.path.join(root, cwd.lstrip("/"), user_path))
    if not (candidate == root or candidate.startswith(root + os.sep)):
        raise PermissionError("Path escapes sandboxed server root")
    return candidate


def to_virtual_path(root: str, real_path: str) -> str:
    """Chuyển đường dẫn tuyệt đối trên OS thành virtual path FTP (bắt đầu bằng /)."""
    root      = os.path.abspath(root)
    real_path = os.path.abspath(real_path)
    rel       = os.path.relpath(real_path, root)
    return "/" if rel == "." else "/" + rel.replace(os.sep, "/")


def mdtm_format(path: str) -> str:
    """Trả về thời gian sửa đổi file theo định dạng MDTM (YYYYMMDDHHmmSS)."""
    return time.strftime("%Y%m%d%H%M%S", time.localtime(os.path.getmtime(path)))


def to_net_ascii(data: bytes) -> bytes:
    """Chuyển text local (LF/CR) sang FTP TYPE A network ASCII (CRLF)."""
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    return text.encode("utf-8")


def from_net_ascii(data: bytes) -> bytes:
    """Chuyển FTP TYPE A network ASCII (CRLF) về text local (LF)."""
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.encode("utf-8")


def setup_logger(name: str, logfile: str = None) -> logging.Logger:
    """Tạo logger với StreamHandler (và FileHandler nếu có logfile)."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    fmt = logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s",
                            datefmt="%H:%M:%S")
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    if logfile:
        fh = logging.FileHandler(logfile)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger
