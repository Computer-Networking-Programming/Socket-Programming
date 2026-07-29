# Development Guidelines
## Data storage — Hybrid FTP Personal Cloud Storage

> **Version:** 1.0.0 | **Stack:** Python 3.12 · socket · threading · hashlib · struct | **Last updated:** July 2026

---

# Table of Contents

1. Project Structure
2. Naming Conventions
3. Python Code Style
4. Documentation Practices
5. Socket Programming Standards
6. FTP Protocol Standards
7. Reliable Data Transfer (RDT) Standards
8. Concurrency Standards
9. Security & File System Rules
10. Testing Standards
11. Git & Collaboration Rules
12. AI Usage Policy
13. Quick Reference Cheatsheet

---

# 1. Project Structure

Data storage is organized into independent modules. Each module has a single responsibility.

```
Data storage/
│
├── common/
│   ├── rdt.py
│   ├── ftp_codes.py
│   └── utils.py
│
├── server/
│   ├── server.py
│   └── session.py
│
├── client/
│   └── client.py
│
├── tests/
│   ├── test_e2e.py
│   └── test_concurrency.py
│
├── server_root/
│
├── docs/
│   └── DEVELOPMENT_GUIDELINES.md
│
└── README.md
```

## Module Responsibilities

| Module | Responsibility |
|---------|----------------|
| common | Shared networking utilities and helper functions |
| server | FTP server implementation |
| client | Interactive command-line client |
| tests | Automated testing |
| server_root | User storage |

## Dependency Rules

| Module | May Depend On | Must NOT Depend On |
|----------|--------------|--------------------|
| common | Python Standard Library | client, server |
| server | common | client |
| client | common | server |
| tests | all modules | — |

---

# 2. Naming Conventions

Consistency improves readability.

## Files

| Type | Convention | Example |
|------|------------|----------|
| Python files | snake_case.py | server.py |
| Test files | test_xxx.py | test_e2e.py |

---

## Classes

Use PascalCase.

```python
class FTPServer:
    ...

class ClientSession:
    ...

class Packet:
    ...
```

---

## Functions

Use snake_case.

```python
handle_user()

handle_pass()

send_file()

receive_file()

compute_checksum()
```

---

## Variables

Use snake_case.

```python
packet_size

window_size

peer_address

control_socket

data_socket
```

---

## Constants

Use UPPER_CASE.

```python
MAX_PACKET_SIZE = 1024

DEFAULT_WINDOW = 4

DEFAULT_TIMEOUT = 1.0
```

---

# 3. Python Code Style

## Import Order

Imports must appear in the following order.

```python
import hashlib
import socket
import struct
import threading

from common import rdt
from common.utils import sha256_file
```

---

## Line Length

Maximum recommended line length is **100 characters**.

---

## Type Hints

All public methods should include type hints.

```python
def send_file(
    filename: str,
    address: tuple[str, int]
) -> None:
    ...
```

---

## Docstrings

Every public function should include a docstring.

```python
def compute_checksum(data: bytes) -> int:
    """
    Compute the Internet checksum for a byte sequence.
    """
```

---

## Comments

Comments explain **why**, not **what**.

Good:

```python
# Retransmit because UDP does not guarantee delivery.
```

Bad:

```python
# Send packet
socket.sendto(...)
```

---

# 4. Documentation Practices

Each source file begins with a header.

```python
"""
server.py

Main FTP server implementation.

Author:
Date:
"""
```

Public functions should describe:

- Purpose
- Parameters
- Return value
- Exceptions

Example

```python
def receive_packet() -> Packet:
    """
    Receive one RDT packet.

    Returns
    -------
    Packet
        Parsed packet object.
    """
```

---

# 5. Socket Programming Standards

## TCP Control Channel

TCP is used exclusively for FTP commands.

Examples:

- USER
- PASS
- LIST
- CWD
- PWD
- STOR
- RETR
- HASH
- QUIT

No file data may be transferred through the control channel.

---

## UDP Data Channel

UDP is used exclusively for file transfer.

Reliability is implemented by the custom RDT layer.

---

## Socket Lifecycle

Every socket must follow this lifecycle.

```
socket()

↓

bind()

↓

listen()

↓

accept()

↓

close()
```

Always close sockets properly.

---

## Timeouts

Sockets performing network I/O must use timeouts.

```python
socket.settimeout(1.0)
```

Avoid infinite blocking operations.

---

## Exception Handling

Never write

```python
except:
```

Instead

```python
except socket.timeout:
    ...

except OSError:
    ...
```

---

# 6. FTP Protocol Standards

Data storage follows standard FTP command semantics.

## Authentication

```
USER

PASS
```

---

## Directory Commands

```
PWD

LIST

CWD

MKD

RMD

DELE

RNFR

RNTO
```

---

## File Commands

```
STOR

RETR

HASH
```

---

## Connection Commands

```
PASV

PORT

QUIT
```

---

## Standard Reply Codes

| Code | Meaning |
|------|----------|
|220|Service Ready|
|221|Closing Connection|
|226|Transfer Complete|
|230|Login Successful|
|331|Username OK|
|425|Cannot Open Data Connection|
|530|Not Logged In|
|550|File Unavailable|

---

# 7. Reliable Data Transfer (RDT) Standards

## Packet Header

```
| SEQ | ACK | FLAGS | WINDOW | LENGTH | CHECKSUM |
```

---

## Checksum

Data storage uses the standard Internet one's-complement checksum.

Corrupted packets must be discarded.

---

## Selective Repeat

Requirements

- Individual ACKs
- Out-of-order buffering
- Duplicate detection
- Independent retransmission

---

## Sliding Window

Effective window size

```
min(
    congestion_window,
    receiver_window,
    MAX_WINDOW
)
```

---

## Congestion Control

Data storage uses Additive Increase Multiplicative Decrease (AIMD).

```
Successful round

↓

cwnd += 1
```

```
Timeout

↓

cwnd = max(1, cwnd // 2)
```

---

## Handshake

```
SYN

↓

SYN-ACK

↓

ACK
```

---

## Connection Teardown

```
FIN

↓

ACK
```

---

# 8. Concurrency Standards

Each connected client owns an independent session.

```
accept()

↓

Thread()

↓

ClientSession()
```

Rules

- One thread per client
- Never share session state
- Protect shared resources with locks
- Never block unrelated clients

---

# 9. Security & File System Rules

## Path Sandboxing

Clients must never access files outside their storage directory.

Reject paths such as

```
../../secret.txt
```

Use normalized paths before accessing the filesystem.

---

## Binary File Support

Always open files using binary mode.

```python
open(path, "rb")

open(path, "wb")
```

---

## Integrity Verification

Every transferred file may be verified using SHA-256.

```
Client Hash

↓

Server Hash

↓

Compare
```

---

# 10. Testing Standards

## Required Tests

| Component | Test Requirement |
|------------|------------------|
| Login | Valid and invalid authentication |
| Directory | LIST, CWD, PWD |
| Upload | Binary files |
| Download | Integrity verification |
| Packet Loss | 15% simulated loss |
| Hash | SHA-256 comparison |
| Concurrency | Five simultaneous clients |

---

## Test Naming

```
test_login_success()

test_upload_binary()

test_download_integrity()

test_multiple_clients()
```

---

# 11. Git & Collaboration Rules

## Branch Strategy

```
main

develop

feature/xxx

fix/xxx
```

---

## Commit Format

Use Conventional Commits.

Examples

```
feat: implement selective repeat sender

fix: prevent duplicate acknowledgements

docs: update README

test: add packet checksum tests

refactor: simplify session management
```

Rules

- Never commit directly to main.
- Never commit debug code.
- Keep commits focused.

---

# 12. AI Usage Policy

AI tools may be used for

- Boilerplate generation
- Debugging
- Documentation
- Code review
- Architecture discussion

Requirements

- Review all generated code.
- Understand every committed line.
- Record AI usage in the project log.
- Be able to explain all submitted code.

---

# 13. Quick Reference Cheatsheet

## Naming

```
Files

snake_case.py

Classes

PascalCase

Functions

snake_case

Variables

snake_case

Constants

UPPER_CASE
```

---

## Socket Architecture

```
TCP

↓

FTP Commands

UDP

↓

Reliable File Transfer
```

---

## Packet Header

```
SEQ

ACK

FLAGS

WINDOW

LENGTH

CHECKSUM
```

---

## FTP Commands

```
USER
PASS
LIST
PWD
CWD
MKD
RMD
DELE
RNFR
RNTO
STOR
RETR
HASH
PASV
PORT
QUIT
```

---

## Development Workflow

```
Feature Branch

↓

Implement

↓

Test

↓

Pull Request

↓

Review

↓

Merge
```

---

*This document is maintained collaboratively by the Data storage development team and should be updated whenever development practices evolve.*
