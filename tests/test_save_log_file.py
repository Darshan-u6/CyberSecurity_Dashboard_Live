import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from unittest.mock import MagicMock, mock_open, patch

# Mock dependencies that are not available in the environment
mock_modules = [
    'mysql', 'mysql.connector', 'fpdf', 'passlib', 'passlib.context',
    'ldap3', 'ldap3.utils', 'ldap3.utils.conv', 'requests', 'scapy', 'scapy.all', 'jose', 'packaging'
]

for module in mock_modules:
    m = MagicMock()
    sys.modules[module] = m
    # Special handling for packages
    if module in ['ldap3', 'mysql', 'passlib', 'scapy']:
        m.__path__ = []

from main import save_log_file

def test_save_log_file_success():
    filename = "test_log.txt"
    content = "This is a test log."

    m_open = mock_open()
    with patch('builtins.open', m_open):
        with patch('os.makedirs') as mock_makedirs:
            save_log_file(filename, content)

            mock_makedirs.assert_called_once_with("logs", exist_ok=True)
            m_open.assert_called_once_with(os.path.join("logs", filename), "w")
            m_open().write.assert_called_once_with(content)

def test_save_log_file_exception():
    filename = "test_log.txt"
    content = "This is a test log."

    with patch('os.makedirs', side_effect=Exception("Test Error")):
        with patch('builtins.print') as mock_print:
            save_log_file(filename, content)

            mock_print.assert_called_once_with("Error saving log file: Test Error")
