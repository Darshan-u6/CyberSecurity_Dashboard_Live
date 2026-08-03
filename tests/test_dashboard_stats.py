import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from unittest.mock import MagicMock, patch

# Mock dependencies that are not available in the environment
mock_modules = [
    'mysql', 'mysql.connector', 'fpdf', 'passlib', 'passlib.context',
    'ldap3', 'ldap3.utils', 'ldap3.utils.conv', 'requests', 'scapy', 'scapy.all', 'packaging'
]

for module in mock_modules:
    m = MagicMock()
    sys.modules[module] = m
    # Special handling for packages
    if module in ['ldap3', 'mysql', 'passlib', 'scapy']:
        m.__path__ = []

from main import dashboard_stats
import pytest

@patch('main.get_db_connection')
def test_dashboard_stats_high_threat(mock_get_db):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_get_db.return_value = mock_conn
    mock_conn.cursor.return_value = mock_cursor

    # 1. req_counts
    # 2. subnet hosts (ip, open_ports)
    mock_cursor.fetchall.side_effect = [
        [("Pending", 1), ("Processing", 1), ("Completed", 2), ("Approved", 1)],
        [("10.21.1.1", "80"), ("10.22.1.1", "445")]
    ]
    # 1. high_risk_scans
    # 2. intrusion_count
    mock_cursor.fetchone.side_effect = [
        (3,),
        (6,)
    ]

    result = dashboard_stats(user={})

    assert result['threat_level'] == 'HIGH'
    assert result['active_scans'] == 1
    assert result['pending_requests'] == 1
    assert result['completed_reports'] == 3
    assert result['intrusions'] == 6
    assert result['high_risk_assets'] == 3

    # Check subnet health
    assert len(result['subnet_health']) == 2

    subnets = {s['subnet']: s['score'] for s in result['subnet_health']}
    assert subnets['10.21.1.0/24'] == 100
    assert subnets['10.22.1.0/24'] == 0 # 445 is risky, 100 - (1/1)*100

    # Check zone status
    zones = {z['name']: z['status'] for z in result['zone_status']}
    assert zones['Data Centre'] == 'Secure' # 10.21 is Data Centre, score 100
    assert zones['Admin Block'] == 'Alert' # 10.22 is Admin Block, score 0 (100% risky, > 0.3)

@patch('main.get_db_connection')
def test_dashboard_stats_elevated_threat(mock_get_db):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_get_db.return_value = mock_conn
    mock_conn.cursor.return_value = mock_cursor

    mock_cursor.fetchall.side_effect = [
        [("Pending", 3), ("Processing", 0)],
        []
    ]
    mock_cursor.fetchone.side_effect = [
        (1,), # high_risk_scans
        (0,)  # intrusion_count
    ]

    result = dashboard_stats(user={})

    assert result['threat_level'] == 'ELEVATED'
    assert result['active_scans'] == 0
    assert result['pending_requests'] == 3
    assert result['intrusions'] == 0
    assert result['high_risk_assets'] == 1

@patch('main.get_db_connection')
def test_dashboard_stats_low_threat(mock_get_db):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_get_db.return_value = mock_conn
    mock_conn.cursor.return_value = mock_cursor

    mock_cursor.fetchall.side_effect = [
        [("Pending", 1), ("Processing", 0)],
        [("10.24.1.1", "80"), ("10.25.1.1", "443")]
    ]
    mock_cursor.fetchone.side_effect = [
        (0,), # high_risk_scans
        (2,)  # intrusion_count
    ]

    result = dashboard_stats(user={})

    assert result['threat_level'] == 'LOW'
    assert result['active_scans'] == 0
    assert result['pending_requests'] == 1
    assert result['intrusions'] == 2
    assert result['high_risk_assets'] == 0

@patch('main.get_db_connection')
def test_dashboard_stats_zone_fallback_empty_db(mock_get_db):
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_get_db.return_value = mock_conn
    mock_conn.cursor.return_value = mock_cursor

    mock_cursor.fetchall.side_effect = [
        [],
        []
    ]
    mock_cursor.fetchone.side_effect = [
        (0,),
        (0,)
    ]

    result = dashboard_stats(user={})

    zones = {z['name']: z['status'] for z in result['zone_status']}
    assert zones['Dept. Networks'] == 'Monitoring'
    assert zones['Hostel WiFi'] == 'Active'
    assert zones['Data Centre'] == 'Secure'
    assert zones['Admin Block'] == 'Secure'
    assert zones['Research Park'] == 'Secure'

@patch('main.get_db_connection')
def test_dashboard_stats_db_error_fallback(mock_get_db):
    mock_get_db.side_effect = Exception("DB Connection Failed")

    result = dashboard_stats(user={})

    assert result['threat_level'] == 'UNKNOWN'
    assert result['active_scans'] == 0
    assert result['pending_requests'] == 0
    assert result['completed_reports'] == 0
    assert result['intrusions'] == 0
    assert result['high_risk_assets'] == 0
    assert result['subnet_health'] == []
    assert result['zone_status'] == []
