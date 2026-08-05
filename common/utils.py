"""
utils.py
Shared utilities: hashing, path sandbox, MDTM, ASCII TYPE conversion.
"""
import hashlib
import logging
import os
import time


def file_hash(path: str, algo: str = "sha256", chunk_size: int = 65536) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def bytes_hash(data: bytes, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


def safe_join(root: str, cwd: str, user_path: str) -> str:
    """Resolve client path inside server root; raise PermissionError on escape."""
    root = os.path.abspath(root)
    if user_path in ("", None):
        return os.path.abspath(os.path.join(root, cwd.lstrip("/")))
    if user_path.startswith("/"):
        candidate = os.path.abspath(os.path.join(root, user_path.lstrip("/")))
    else:
        candidate = os.path.abspath(os.path.join(root, cwd.lstrip("/"), user_path))
    if not (candidate == root or candidate.startswith(root + os.sep)):
        raise PermissionError("Path escapes sandboxed server root")
    return candidate


def to_virtual_path(root: str, real_path: str) -> str:
    root = os.path.abspath(root)
    real_path = os.path.abspath(real_path)
    rel = os.path.relpath(real_path, root)
    return "/" if rel == "." else "/" + rel.replace(os.sep, "/")


def mdtm_format(path: str) -> str:
    ts = os.path.getmtime(path)
    return time.strftime("%Y%m%d%H%M%S", time.localtime(ts))


def to_net_ascii(data: bytes) -> bytes:
    """Local text -> FTP TYPE A network ASCII (normalize to CRLF)."""
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\n", "\r\n")
    return text.encode("utf-8")


def from_net_ascii(data: bytes) -> bytes:
    """FTP TYPE A network ASCII -> local text (CRLF/CR -> LF)."""
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.encode("utf-8")


def setup_logger(name: str, logfile: str = None) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    fmt = logging.Formatter(
        "[%(asctime)s] %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    if logfile:
        fh = logging.FileHandler(logfile)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger