import socket, threading
import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

print(PROJECT_ROOT)
print(sys.path[0])
from common import rdt

srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.1", 0))
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cli.bind(("127.0.0.1", 0))

data = {}
def recv_side():
    peer = rdt.handshake_passive(srv, timeout=10)
    data["out"] = rdt.SRReceiver(srv).recv()

t = threading.Thread(target=recv_side); t.start()
peer = rdt.handshake_active(cli, srv.getsockname())
payload = os.urandom(100000)
rdt.SRSender(cli, peer).send(payload)
t.join(timeout=15)

print("OK - khop du lieu" if data.get("out") == payload else "FAIL - khong khop")