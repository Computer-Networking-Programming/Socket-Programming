import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

print(PROJECT_ROOT)
print(sys.path[0])
from common import ftp_codes
print(ftp_codes.make_reply(230))
print(ftp_codes.make_reply(550, "myfile.txt not found"))
print(ftp_codes.exists(230), ftp_codes.exists(999))