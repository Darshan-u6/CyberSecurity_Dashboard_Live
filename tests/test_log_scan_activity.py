import unittest
from unittest.mock import patch, MagicMock
import sys

# Mock mysql.connector before importing main to prevent ModuleNotFoundError if it's not installed
sys.modules['mysql.connector'] = MagicMock()

from main import log_scan_activity
from freezegun import freeze_time

class TestLogScanActivity(unittest.TestCase):
    @patch('main.get_db_connection')
    @freeze_time('2023-10-01 12:00:00')
    def test_log_scan_activity_success(self, mock_get_db_connection):
        # Setup mock db connection and cursor
        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_conn.cursor.return_value = mock_cursor
        mock_get_db_connection.return_value = mock_conn

        # Call the function
        log_scan_activity('VAPT', '192.168.1.1', 'Completed', 'vapt_log.txt')

        # Assertions
        mock_get_db_connection.assert_called_once()
        mock_conn.cursor.assert_called_once()
        mock_cursor.execute.assert_called_once_with(
            "INSERT INTO scan_activity (scan_type, target, status, log_filename, timestamp) VALUES (%s, %s, %s, %s, %s)",
            ('VAPT', '192.168.1.1', 'Completed', 'vapt_log.txt', '2023-10-01T12:00:00')
        )
        mock_conn.commit.assert_called_once()
        mock_conn.close.assert_called_once()

    @patch('builtins.print')
    @patch('main.get_db_connection')
    def test_log_scan_activity_exception(self, mock_get_db_connection, mock_print):
        # Setup mock to raise exception
        mock_get_db_connection.side_effect = Exception("DB Connection Failed")

        # Call the function
        log_scan_activity('VAPT', '192.168.1.1', 'Failed', 'vapt_log.txt')

        # Assertions
        mock_get_db_connection.assert_called_once()
        mock_print.assert_called_once_with("Error logging scan activity: DB Connection Failed")

if __name__ == '__main__':
    unittest.main()
