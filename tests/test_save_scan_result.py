import unittest
from unittest.mock import patch, MagicMock
import datetime

from main import save_scan_result

class TestSaveScanResult(unittest.TestCase):
    @patch('main.get_db_connection')
    @patch('main.datetime')
    def test_save_scan_result_success(self, mock_datetime, mock_get_db_connection):
        # Setup mocks
        mock_now = datetime.datetime(2023, 1, 1, 12, 0, 0)
        mock_datetime.now.return_value = mock_now

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_conn.cursor.return_value = mock_cursor
        mock_get_db_connection.return_value = mock_conn

        # Call the function
        save_scan_result('192.168.1.1', '80,443', '80', 'completed')

        # Assertions
        mock_get_db_connection.assert_called_once()
        mock_conn.cursor.assert_called_once()

        # Verify execute was called correctly
        expected_query = "INSERT INTO scan_results (ip, ports, open_ports, status, timestamp) VALUES (%s, %s, %s, %s, %s)"
        expected_params = ('192.168.1.1', '80,443', '80', 'completed', mock_now.isoformat())
        mock_cursor.execute.assert_called_once_with(expected_query, expected_params)

        # Verify transaction methods were called
        mock_conn.commit.assert_called_once()
        mock_conn.close.assert_called_once()

    @patch('main.get_db_connection')
    @patch('builtins.print')
    def test_save_scan_result_exception(self, mock_print, mock_get_db_connection):
        # Setup mock to raise an exception
        mock_get_db_connection.side_effect = Exception("Database connection failed")

        # Call the function
        save_scan_result('192.168.1.1', '80,443', '80', 'failed')

        # Verify the exception was caught and printed
        mock_print.assert_called_once_with("Error saving scan result: Database connection failed")
        mock_get_db_connection.assert_called_once()

if __name__ == '__main__':
    unittest.main()
