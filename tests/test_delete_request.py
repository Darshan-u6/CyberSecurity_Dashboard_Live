import sys
import os
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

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

# Ensure JWT_SECRET_KEY is set to avoid ValueError on initialization
os.environ['JWT_SECRET_KEY'] = 'test_secret_key'

from fastapi.testclient import TestClient
from fastapi import HTTPException
from main import app, get_current_admin

# Override the admin dependency to bypass auth
app.dependency_overrides[get_current_admin] = lambda: {"username": "admin", "role": "admin"}
client = TestClient(app)

@patch("main.get_db_connection")
def test_delete_request_success(mock_get_db_connection):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_conn.cursor.return_value = mock_cursor
    mock_get_db_connection.return_value = mock_conn

    response = client.delete("/admin/delete-request/123")

    mock_cursor.execute.assert_called_once_with("DELETE FROM requests WHERE id = %s", (123,))
    mock_conn.commit.assert_called_once()
    mock_conn.close.assert_called_once()

    assert response.status_code == 200
    assert response.json() == {"success": True, "message": "Request deleted successfully"}

@patch("main.get_db_connection")
def test_delete_request_db_error(mock_get_db_connection):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_conn.cursor.return_value = mock_cursor
    mock_get_db_connection.return_value = mock_conn

    mock_cursor.execute.side_effect = Exception("Database error")

    response = client.delete("/admin/delete-request/123")

    mock_cursor.execute.assert_called_once_with("DELETE FROM requests WHERE id = %s", (123,))

    assert response.status_code == 500
    assert response.json() == {"detail": "Database error"}
