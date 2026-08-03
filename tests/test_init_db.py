import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from unittest.mock import MagicMock, patch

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

from main import init_db
import main

@patch('main.get_db_connection')
def test_init_db_success(mock_get_db_connection):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_conn.cursor.return_value = mock_cursor
    mock_get_db_connection.return_value = mock_conn

    init_db()

    mock_conn.cursor.assert_called_once()
    assert mock_cursor.execute.call_count == 3

    calls = mock_cursor.execute.call_args_list
    assert "CREATE TABLE IF NOT EXISTS scan_results" in calls[0][0][0]
    assert "CREATE TABLE IF NOT EXISTS scan_activity" in calls[1][0][0]
    assert "CREATE TABLE IF NOT EXISTS requests" in calls[2][0][0]

    mock_conn.commit.assert_called_once()
    mock_conn.close.assert_called_once()


@patch('main.get_db_connection')
@patch('builtins.print')
def test_init_db_exception(mock_print, mock_get_db_connection):
    mock_get_db_connection.side_effect = Exception("test db error")

    init_db()

    mock_print.assert_called_once_with("Database Init Error: test db error")
