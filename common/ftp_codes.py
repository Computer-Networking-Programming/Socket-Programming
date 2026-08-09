"""
ftp_codes.py
FTP reply codes and helper functions used by server and client.
"""
from typing import Dict

FTP_CODES: Dict[int, str] = {
    120: "Service ready in n minutes.",
    220: "FTP Server Ready.",
    221: "Goodbye.",
    421: "Service not available, closing control connection.",
    230: "User logged in, proceed.",
    331: "User name okay, need password.",
    332: "Need account for login.",
    530: "Not logged in.",
    200: "Command OK.",
    202: "Command not implemented, superfluous at this site.",
    211: "System status.",
    213: "File status.",
    214: "Help message.",
    500: "Syntax error, command unrecognized.",
    501: "Syntax error in parameters or arguments.",
    502: "Command not implemented.",
    503: "Bad sequence of commands.",
    504: "Command parameter not implemented.",
    125: "Data connection already open; transfer starting.",
    150: "File status okay, open data connection.",
    225: "No transfer in progress; nothing to abort.",
    226: "Transfer complete.",
    227: "Entering Passive Mode.",
    425: "Cannot open data connection.",
    426: "Connection closed; transfer aborted.",
    250: "Requested file action completed.",
    257: "",
    350: "Requested file action pending further information.",
    450: "Requested file action not taken; file unavailable.",
    451: "Requested action aborted. Local error.",
    452: "Requested action not taken. Insufficient storage.",
    550: "File unavailable (not found, no access, or is a directory).",
    551: "Requested action aborted. Page type unknown.",
    552: "Requested file action aborted. Storage allocation exceeded.",
    553: "Requested action not taken. File name not allowed.",
}


def get_message(code: int) -> str:
    return FTP_CODES.get(code, "")


def make_reply(code: int, extra: str = "") -> bytes:
    """
    - Có extra  → chỉ dùng extra (không ghép text mặc định)
    - Không extra → dùng text trong FTP_CODES
    """
    if extra:
        message = extra
    else:
        message = get_message(code)
    return f"{code} {message}\r\n".encode("utf-8")


def is_success(code: int) -> bool:
    return 200 <= code < 300


def is_intermediate(code: int) -> bool:
    return (100 <= code < 200) or (300 <= code < 400)


def is_error(code: int) -> bool:
    return code >= 400


def exists(code: int) -> bool:
    return code in FTP_CODES