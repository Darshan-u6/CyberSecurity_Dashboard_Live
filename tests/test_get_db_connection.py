import sys
import os
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock dependencies that are not available in the environment
mock_modules = [
    'fpdf', 'passlib', 'passlib.context',
    'ldap3', 'ldap3.utils', 'ldap3.utils.conv', 'requests', 'scapy', 'scapy.all', 'jose',
]

for module in mock_modules:
    if module not in sys.modules:
        m = MagicMock()
        sys.modules[module] = m
        if module in ['ldap3', 'passlib', 'scapy']:
            m.__path__ = []

from main import get_db_connection

@patch('main.mysql.connector.connect')
def test_get_db_connection_defaults(mock_connect):
    with patch.dict('os.environ', {}, clear=True):
        get_db_connection()
        mock_connect.assert_called_once_with(
            host="localhost",
            user="cyberadmin",
            password="Cyber@001",
            database="Cyberscans_db"
        )

@patch('main.mysql.connector.connect')
def test_get_db_connection_custom_env(mock_connect):
    env_vars = {
        "DB_HOST": "custom_host",
        "DB_USER": "custom_user",
        "DB_PASS": "custom_pass",
        "DB_NAME": "custom_db"
    }
    with patch.dict('os.environ', env_vars, clear=True):
        get_db_connection()
        mock_connect.assert_called_once_with(
            host="custom_host",
            user="custom_user",
            password="custom_pass",
            database="custom_db"
        )
