import os
import sys

# Thêm thư mục gốc project vào PYTHONPATH
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from common.utils import file_hash

# Đường dẫn tới thư mục data
DATA_DIR = os.path.join(os.path.dirname(__file__), "data")

# Đường dẫn tới file sample
SAMPLE_FILE = os.path.join(DATA_DIR, "sample.txt")

print(file_hash(SAMPLE_FILE))