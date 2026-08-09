"""
server/server.py
FTP Server entry point — TCP listener, một thread mỗi client.

[GIỮ NGUYÊN] Toàn bộ logic. Chỉ cập nhật import path và thêm docstring.
"""
import os
import socket
import sys
import threading

CURRENT_DIR  = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server.session import ClientSession


class FTPServer:
    """
    TCP server lắng nghe kết nối FTP.
    Mỗi kết nối mới được xử lý trong một daemon thread độc lập.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 2121, root_dir: str = None):
        self.host     = host
        self.port     = port
        self.root_dir = root_dir or os.path.join(PROJECT_ROOT, "server_root")
        os.makedirs(self.root_dir, exist_ok=True)

    def start(self):
        """Khởi động server và chấp nhận kết nối vô hạn."""
        print(f"[*] Project root : {PROJECT_ROOT}")
        print(f"[*] Server root  : {self.root_dir}")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(10)

        print("=" * 60)
        print("  Hybrid FTP Server")
        print(f"  Listening on TCP {self.host}:{self.port}")
        print(f"  Storage Root: {self.root_dir}")
        print("=" * 60)

        try:
            while True:
                client_sock, client_addr = srv.accept()
                print(f"[+] New connection from {client_addr}")
                session = ClientSession(client_sock, client_addr, self.root_dir)
                threading.Thread(target=session.run, daemon=True).start()
        except KeyboardInterrupt:
            print("\n[-] Server shutting down.")
        finally:
            srv.close()


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) >= 2 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) >= 3 else 2121
    FTPServer(host=host, port=port).start()
