"""
server.py
Hybrid FTP Server entrypoint — TCP control listener, one thread per client.
"""
import os
import socket
import sys
import threading

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from server.session import ClientSession
except ImportError:
    from session import ClientSession


class FTPServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 21, root_dir: str = None):
        self.host = host
        self.port = port
        self.root_dir = root_dir or os.path.join(PROJECT_ROOT, "server_root")
        if not os.path.exists(self.root_dir):
            os.makedirs(self.root_dir)

    def start(self):
        print(f"[*] Project root : {PROJECT_ROOT}")
        print(f"[*] Server root  : {self.root_dir}")
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((self.host, self.port))
        server_sock.listen(10)

        print("=" * 60)
        print("  Hybrid FTP Server")
        print(f"  Listening on TCP {self.host}:{self.port}")
        print(f"  Storage Root: {self.root_dir}")
        print("=" * 60)

        try:
            while True:
                client_sock, client_addr = server_sock.accept()
                print(f"[+] New connection from {client_addr}")
                session = ClientSession(client_sock, client_addr, self.root_dir)
                t = threading.Thread(target=session.run, daemon=True)
                t.start()
        except KeyboardInterrupt:
            print("\n[-] Server shutting down.")
        finally:
            server_sock.close()


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) >= 2 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) >= 3 else 21
    FTPServer(host=host, port=port).start()