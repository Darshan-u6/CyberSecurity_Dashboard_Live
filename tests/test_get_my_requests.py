import pytest
from unittest.mock import patch, MagicMock
from fastapi import HTTPException
from main import get_my_requests

def test_get_my_requests_success_same_user():
    # Arrange
    username = "testuser"
    user_dict = {"username": "testuser", "role": "user"}

    mock_conn = MagicMock()
    mock_cursor = MagicMock()

    # Mocking rows returned from DB
    # id, username, scan_type, target, description, priority, status, zip_filename, report_filename, timestamp
    mock_rows = [
        (1, "testuser", "VAPT", "example.com", "Test desc", "High", "Completed", "test.zip", "test.pdf", "2024-01-01 10:00:00")
    ]
    mock_cursor.fetchall.return_value = mock_rows
    mock_conn.cursor.return_value = mock_cursor

    with patch("main.get_db_connection", return_value=mock_conn):
        # Act
        result = get_my_requests(username=username, user=user_dict)

        # Assert
        assert "requests" in result
        assert len(result["requests"]) == 1
        assert result["requests"][0]["id"] == 1
        assert result["requests"][0]["username"] == "testuser"
        assert result["requests"][0]["scan_type"] == "VAPT"
        assert result["requests"][0]["target"] == "example.com"
        assert result["requests"][0]["description"] == "Test desc"
        assert result["requests"][0]["priority"] == "High"
        assert result["requests"][0]["status"] == "Completed"
        assert result["requests"][0]["zip_filename"] == "test.zip"
        assert result["requests"][0]["report_filename"] == "test.pdf"
        assert result["requests"][0]["timestamp"] == "2024-01-01 10:00:00"

        mock_cursor.execute.assert_called_once_with(
            "SELECT * FROM requests WHERE username = %s ORDER BY timestamp DESC",
            ("testuser",)
        )
        mock_conn.close.assert_called_once()


def test_get_my_requests_success_admin():
    # Arrange
    target_username = "otheruser"
    user_dict = {"username": "adminuser", "role": "admin"}

    mock_conn = MagicMock()
    mock_cursor = MagicMock()

    mock_rows = [
        (2, "otheruser", "Vulnerability Scan", "192.168.1.1", "Desc", "Medium", "Pending", None, None, "2024-01-02 10:00:00")
    ]
    mock_cursor.fetchall.return_value = mock_rows
    mock_conn.cursor.return_value = mock_cursor

    with patch("main.get_db_connection", return_value=mock_conn):
        # Act
        result = get_my_requests(username=target_username, user=user_dict)

        # Assert
        assert "requests" in result
        assert len(result["requests"]) == 1
        assert result["requests"][0]["id"] == 2
        assert result["requests"][0]["username"] == "otheruser"

        mock_cursor.execute.assert_called_once_with(
            "SELECT * FROM requests WHERE username = %s ORDER BY timestamp DESC",
            ("otheruser",)
        )


def test_get_my_requests_access_denied():
    # Arrange
    target_username = "otheruser"
    user_dict = {"username": "testuser", "role": "user"}

    # Act & Assert
    with pytest.raises(HTTPException) as exc_info:
        get_my_requests(username=target_username, user=user_dict)

    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "Access denied"


def test_get_my_requests_db_error():
    # Arrange
    username = "testuser"
    user_dict = {"username": "testuser", "role": "user"}

    with patch("main.get_db_connection", side_effect=Exception("DB Connection failed")):
        # Act & Assert
        with pytest.raises(HTTPException) as exc_info:
            get_my_requests(username=username, user=user_dict)

        assert exc_info.value.status_code == 500
        assert exc_info.value.detail == "Database Error"
