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

from fastapi import HTTPException
from main import get_logs
import pytest
import subprocess

def test_get_logs_success_no_filter():
    with patch('platform.system', return_value='Linux'), \
         patch('os.path.exists', return_value=True), \
         patch('subprocess.run') as mock_run:

        mock_process = MagicMock()
        mock_process.stdout = "line 1\nline 2\nline 3"
        mock_run.return_value = mock_process

        res = get_logs(filter_date=None, user={})

        assert res == {"system_logs": ["line 1", "line 2", "line 3"]}
        mock_run.assert_called_once_with(['tail', '-n', '20', '/var/log/syslog'], capture_output=True, text=True)

def test_get_logs_success_with_filter():
    with patch('platform.system', return_value='Linux'), \
         patch('os.path.exists', return_value=True), \
         patch('subprocess.run') as mock_run:

        mock_process = MagicMock()
        mock_process.stdout = "2023-10-25 log 1\n2023-10-26 log 2\n2023-10-25 log 3"
        mock_run.return_value = mock_process

        res = get_logs(filter_date="2023-10-25", user={})

        assert res == {"system_logs": ["2023-10-25 log 1", "2023-10-25 log 3"]}
        mock_run.assert_called_once_with(['tail', '-n', '20', '/var/log/syslog'], capture_output=True, text=True)

def test_get_logs_not_linux():
    with patch('platform.system', return_value='Windows'):
        res = get_logs(filter_date=None, user={})
        assert res == {"system_logs": []}

def test_get_logs_file_not_found():
    with patch('platform.system', return_value='Linux'), \
         patch('os.path.exists', return_value=False):
        res = get_logs(filter_date=None, user={})
        assert res == {"system_logs": []}

def test_get_logs_exception():
    with patch('platform.system', return_value='Linux'), \
         patch('os.path.exists', return_value=True), \
         patch('subprocess.run', side_effect=Exception("mocked error")):

        res = get_logs(filter_date=None, user={})

        assert res == {"system_logs": "Could not fetch system logs."}
