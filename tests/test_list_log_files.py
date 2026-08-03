import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from unittest.mock import MagicMock, patch

# Ensure JWT_SECRET_KEY is set before importing main
os.environ['JWT_SECRET_KEY'] = 'test_key'

mock_modules = [
    'mysql', 'mysql.connector', 'fpdf', 'passlib', 'passlib.context',
    'ldap3', 'ldap3.utils', 'ldap3.utils.conv', 'requests', 'scapy', 'scapy.all', 'jose', 'packaging',
    'passlib.hash'
]

for module in mock_modules:
    if module not in sys.modules:
        m = MagicMock()
        sys.modules[module] = m
        if module in ['ldap3', 'mysql', 'passlib', 'scapy']:
            m.__path__ = []

from main import list_log_files
import datetime

@patch('main.os.makedirs')
@patch('main.os.listdir')
@patch('main.os.stat')
def test_list_log_files(mock_stat, mock_listdir, mock_makedirs):
    mock_listdir.return_value = ['file1.log', 'file2.log']

    class MockStat:
        def __init__(self, size, mtime):
            self.st_size = size
            self.st_mtime = mtime

    def stat_side_effect(path):
        if path.endswith('file1.log'):
            return MockStat(100, 1600000000.0)
        elif path.endswith('file2.log'):
            return MockStat(200, 1600000010.0)
        return MockStat(0, 0)

    mock_stat.side_effect = stat_side_effect

    result = list_log_files(user={"username": "admin"})

    mock_makedirs.assert_called_once_with("logs", exist_ok=True)
    mock_listdir.assert_called_once_with("logs")

    assert "files" in result
    files = result["files"]
    assert len(files) == 2

    assert files[0]["filename"] == "file2.log"
    assert files[0]["size"] == 200
    assert files[0]["date"] == datetime.datetime.fromtimestamp(1600000010.0).strftime('%Y-%m-%d %H:%M:%S')

    assert files[1]["filename"] == "file1.log"
    assert files[1]["size"] == 100
    assert files[1]["date"] == datetime.datetime.fromtimestamp(1600000000.0).strftime('%Y-%m-%d %H:%M:%S')

@patch('main.os.makedirs')
@patch('main.os.listdir')
def test_list_log_files_empty(mock_listdir, mock_makedirs):
    mock_listdir.return_value = []

    result = list_log_files(user={"username": "admin"})

    assert "files" in result
    assert result["files"] == []
