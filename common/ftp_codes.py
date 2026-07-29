"""
ftp_codes.py
Contains FTP reply codes and helper functions used by server and client

Author: Huynh Phuc Nguyen
Date: 07-28-2026

"""
from typing import Dict

FTP_CODES = {
    # Connection Management
    # Server availability and connection lifecycle.
    120: "Service ready in n minutes.",
    220: "CloudVault FTP Server Ready.",
    221: "Goodbye.",
    421: "Service not available, closing control connection.",

    # Authentication
    # User login and authentication.
    230: "User logged in, proceed.",
    331: "User name okay, need password.",
    332: "Need account for login.",
    530: "Not logged in.",

    # Command Status
    # General command execution results.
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

    # Data Connection & File Transfer
    # Opening, using, and closing the data connection.
    125: "Data connection already open; transfer starting.",
    150: "File status okay; about to open data connection.",
    225: "No transfer in progress; nothing to abort.",
    226: "Closing data connection. Transfer complete.",
    227: "Entering Passive Mode.",
    425: "Cannot open data connection.",
    426: "Connection closed; transfer aborted.",
    
    # File and Directory Operations
    # File system actions such as create, delete, rename, etc.

    250: "Requested file action completed.",
    257: "Path created.",
    350: "Requested file action pending further information.",
    450: "Requested file action not taken; file unavailable.",
    451: "Requested action aborted. Local error.",
    452: "Requested action not taken. Insufficient storage.",
    550: "File unavailable (not found, no access, or is a directory).",
    551: "Requested action aborted. Page type unknown.",
    552: "Requested file action aborted. Storage allocation exceeded.",
    553: "Requested action not taken. File name not allowed.",
}

# Helper functions
def get_message(code: int) -> str:
    """
        Return the messsage associated with an RTP reply code
        Parameters code: int FTP reply code
        Returns:  str FTP reply messsage
    """

    return FTP_CODES.get(code, "")

def make_reply(code: int, extra: str = "") -> bytes:
    """
        Create a valid ftp_reply
        Parameters:  
            code: int FTP replycode
            extra: str, optional
                Additional information appended after the standard message
        Returns: 
            bytes: FTP response encoded in UTF-8.
    """
    message = get_message(code)
    if extra:
        message = f"{message} {extra}".strip() if message else extra
    return f"{code} {message}\r\n".encode("utf-8")


def is_success(code: int) -> bool:
    """
        Return true if the reply code is a positive comment
    """
    return 200 <= code < 300

def is_intermediate(code: int) -> bool:
    """
        Return true if the reply code is a positive preliminary 
            or positive intermediate reply
    """
    return (100 <= code < 200) or (300 <= code < 400)

def is_error(code: int) -> bool:
    """
        Return true if the code represents an error
    """
    return code >= 400

def exists(code: int) -> bool:
    """Check whether a reply code exists in the table"""
    return code in FTP_CODES

    