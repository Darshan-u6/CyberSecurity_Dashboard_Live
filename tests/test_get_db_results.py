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

# Now we can safely import from main
from fastapi import HTTPException
from main import get_db_results
import pytest

@patch('main.get_db_connection')
def test_get_db_results_success(mock_get_db_connection):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()

    mock_get_db_connection.return_value = mock_conn
    mock_conn.cursor.return_value = mock_cursor

    # Mock data matches: ip, ports, open_ports, status, timestamp
    mock_cursor.fetchall.return_value = [
        ('192.168.1.1', '80,443', '80', 'completed', '2023-01-01 10:00:00'),
        ('10.0.0.1', '22', '22', 'failed', '2023-01-02 11:00:00')
    ]

    response = get_db_results(user={"username": "admin"})

    assert "results" in response
    assert len(response["results"]) == 2
    assert response["results"][0] == {
        "ip": '192.168.1.1',
        "ports": '80,443',
        "open_ports": '80',
        "status": 'completed',
        "timestamp": '2023-01-01 10:00:00'
    }
    assert response["results"][1] == {
        "ip": '10.0.0.1',
        "ports": '22',
        "open_ports": '22',
        "status": 'failed',
        "timestamp": '2023-01-02 11:00:00'
    }

    mock_cursor.execute.assert_called_once_with("SELECT ip, ports, open_ports, status, timestamp FROM scan_results ORDER BY timestamp DESC")
    mock_conn.close.assert_called_once()

@patch('main.get_db_connection')
def test_get_db_results_exception(mock_get_db_connection):
    # Make get_db_connection raise an Exception
    mock_get_db_connection.side_effect = Exception("Database connection failed")

    with pytest.raises(HTTPException) as exc_info:
        get_db_results(user={"username": "admin"})

    assert exc_info.value.status_code == 500
    assert exc_info.value.detail == "Database connection failed"
