"""
utils.py

Utility functions shared by both the client and server.

This module provides:
- SHA-256 hashing for files and byte data.
- Secure path resolution to prevent directory traversal attacks.
- Virtual path conversion for FTP-style paths.
- File modification time formatting (MDTM).
- Logger configuration for console and optional file output.

Author: Huynh Phuc Nguyen
Date: 07-29-2026
"""
import hashlib
import logging
import os
import time


def file_hash(path: str, algo: str = "sha256", chunk_size: int = 65536) -> str:
    """
    Compute the hash value of a file.
    Arguments:
        path(str): Path to the file whose hash will be computed
        algo(str): Hash algorithm to use 
        chunk_size(int): Number of bytes read from the file at each iteration.
        Reading in chunks avoids loading the entire file into memory
    Returns:
        str: Hexadecimal hash string 
    """

    # Create a hash object using the selected algorithm
    h = hashlib.new(algo)

    # Open the file in binary read mode
    # Purpose: Ensure everu byte is read exactly as stored
    with open(path, "rb") as f:

        # Read the file until no data remains
        while True:

            # Read at most chunk_size bytes from the file
            chunk = f.read(chunk_size)

            # if no bytes are returned, the end of the file has been reached
            if not chunk:
                break
            # Update the hash with the newly read bytes
            # The hash is accumulated incrementally across all chunks
            h.update(chunk)
    # Return the final hash as a hexadecimal string
    return h.hexdigest()


def bytes_hash(data: bytes, algo: str = "sha256") -> str:
    """
    Compute the hash value of a byte sequence.

    Arguments:
        data (bytes): Input data whose hash will be computed.
        algo (str): Hash algorithm to use (e.g. "sha256", "md5", "sha1").

    Returns:
        str:
            Hexadecimal hash string.
    """

    # Create a hash object using the selected algorithm.
    h = hashlib.new(algo)

    # Feed the entire byte sequence into the hash object.
    h.update(data)

    # Return the final hash as a hexadecimal string.
    return h.hexdigest()


def safe_join(root: str, cwd: str, user_path: str) -> str:
    """
    Resolve a client-supplied path safely within the server root directory.

    Arguments:
        root (str):Root directory of the server. The returned path is guaranteed to remain inside this directory.
        cwd (str):Current working directory (virtual path).
        user_path (str): Path supplied by the client. May be absolute or relative.

    Returns:
        str: Safe absolute path inside the server root.

    Raises:
        PermissionError: Raised if the resolved path attempts to escape the server root.
    """

    # Convert the server root to an absolute path.
    root = os.path.abspath(root)

    # If no path is supplied, return the current working directory.
    if user_path in ("", None):
        base = os.path.abspath(os.path.join(root, cwd.lstrip("/")))
        return base

    # Handle an absolute virtual path (starts with '/').
    if user_path.startswith("/"):
        # Remove the leading '/' before joining with the server root.
        candidate = os.path.abspath(os.path.join(root, user_path.lstrip("/")))

    # Handle a relative path.
    else:

        # Resolve it relative to the current working directory.
        candidate = os.path.abspath(os.path.join(root,cwd.lstrip("/"),user_path))

    # Verify that the resolved path is still inside the server root.
    # This prevents directory traversal attacks such as "../".
    if not (candidate == root or candidate.startswith(root + os.sep)):
        raise PermissionError(
            "Path escapes sandboxed server root"
        )

    # Return the validated absolute path.
    return candidate


def to_virtual_path(root: str, real_path: str) -> str:
    """
    Convert a real filesystem path into a virtual FTP path.

    Arguments:
        root (str): Root directory of the FTP server.
        real_path (str): Absolute path of the file or directory.

    Returns:
        str: Virtual FTP path relative to the server root.
    """

    # Convert the server root to an absolute path.
    root = os.path.abspath(root)

    # Convert the target path to an absolute path.
    real_path = os.path.abspath(real_path)

    # Compute the relative path from the server root.
    rel = os.path.relpath(real_path, root)

    # Return "/" if the target is the root directory.
    # Otherwise, convert the path separator to '/'.
    return "/" if rel == "." else "/" + rel.replace(os.sep, "/")


def mdtm_format(path: str) -> str:
    """
    Return the last modification time of a file in FTP MDTM format.

    Arguments:
        path (str): Path to the target file.

    Returns:
        str: Last modification time formatted as YYYYMMDDHHMMSS.
    """

    # Get the file's last modification timestamp.
    ts = os.path.getmtime(path)

    # Convert the timestamp into the FTP MDTM format.
    return time.strftime("%Y%m%d%H%M%S",time.localtime(ts))


def setup_logger(name: str, logfile: str = None) -> logging.Logger:
    """
    Create and configure a logger for the application.

    Arguments:
        name (str): Name of the logger.

        logfile (str, optional): Path to the log file. If provided, log messages are written to both the console and the file.

    Returns:
        logging.Logger: Configured logger instance.
    """

    # Get (or create) a logger with the specified name.
    logger = logging.getLogger(name)

    # Set the minimum logging level.
    # INFO and higher-level messages will be recorded.
    logger.setLevel(logging.INFO)

    # If the logger has already been configured,
    # return it directly to avoid adding duplicate handlers.
    if logger.handlers:
        return logger

    # Create a formatter that defines the log message format.
    fmt = logging.Formatter(
        "[%(asctime)s] %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S"
    )

    # Create a console (stream) handler.
    sh = logging.StreamHandler()

    # Apply the formatter to the console handler.
    sh.setFormatter(fmt)

    # Attach the console handler to the logger.
    logger.addHandler(sh)

    # If a log file is specified,
    # create a file handler for writing logs to the file.
    if logfile:
        fh = logging.FileHandler(logfile)

        # Apply the same formatter to the file handler.
        fh.setFormatter(fmt)

        # Attach the file handler to the logger.
        logger.addHandler(fh)

    # Return the configured logger.
    return logger