import sys
import os
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock dependencies that are not available in the environment
mock_modules = [
    'mysql', 'mysql.connector', 'fpdf', 'passlib', 'passlib.context',
    'ldap3', 'ldap3.utils', 'ldap3.utils.conv', 'requests', 'scapy', 'scapy.all', 'jose', 'packaging'
]

for module in mock_modules:
    if module not in sys.modules:
        m = MagicMock()
        sys.modules[module] = m
        # Special handling for packages
        if module in ['ldap3', 'mysql', 'passlib', 'scapy']:
            m.__path__ = []

from main import save_scan_result
import pytest

@patch('main.get_db_connection')
@patch('main.datetime')
def test_save_scan_result_success(mock_datetime, mock_get_db_connection):
    # Setup mock for datetime
    mock_datetime.now.return_value.isoformat.return_value = '2023-01-01T12:00:00'

    # Setup mock for db connection and cursor
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_conn.cursor.return_value = mock_cursor
    mock_get_db_connection.return_value = mock_conn

    # Call the function
    save_scan_result('192.168.1.1', '80,443', '80', 'Completed')

    # Assertions
    mock_get_db_connection.assert_called_once()
    mock_conn.cursor.assert_called_once()

    # Verify execute was called correctly
    mock_cursor.execute.assert_called_once_with(
        "INSERT INTO scan_results (ip, ports, open_ports, status, timestamp) VALUES (%s, %s, %s, %s, %s)",
        ('192.168.1.1', '80,443', '80', 'Completed', '2023-01-01T12:00:00')
    )

    mock_conn.commit.assert_called_once()
    mock_conn.close.assert_called_once()

@patch('main.get_db_connection')
@patch('builtins.print')
def test_save_scan_result_exception(mock_print, mock_get_db_connection):
    # Setup mock to raise an exception
    mock_get_db_connection.side_effect = Exception("DB Connection Failed")

    # Call the function, it should not raise an exception due to the try-except block
    save_scan_result('192.168.1.1', '80,443', '80', 'Completed')

    # Assertions
    mock_get_db_connection.assert_called_once()

    # Verify the error was printed
    mock_print.assert_called_once_with("Error saving scan result: DB Connection Failed")
