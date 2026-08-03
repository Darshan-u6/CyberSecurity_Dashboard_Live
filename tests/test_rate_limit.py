import pytest
from fastapi import HTTPException
import time
from unittest.mock import patch

from main import check_rate_limit, RATE_LIMIT_STORE

def test_rate_limit_success():
    RATE_LIMIT_STORE.clear()
    for _ in range(31):
        check_rate_limit("test_user_1")

    assert len(RATE_LIMIT_STORE["test_user_1"]) == 31

def test_rate_limit_exceeded():
    RATE_LIMIT_STORE.clear()
    for _ in range(31):
        check_rate_limit("test_user_2")

    with pytest.raises(HTTPException) as exc_info:
        # The 32nd request exceeds the limit
        check_rate_limit("test_user_2")
    assert exc_info.value.status_code == 429

@patch("main.time.time")
def test_rate_limit_window_expiration(mock_time):
    RATE_LIMIT_STORE.clear()

    mock_time.return_value = 1000.0
    for _ in range(31):
        check_rate_limit("test_user_3")

    with pytest.raises(HTTPException):
        check_rate_limit("test_user_3")

    # Move forward 61 seconds
    mock_time.return_value = 1061.0

    # Should now be allowed
    check_rate_limit("test_user_3")
    assert len(RATE_LIMIT_STORE["test_user_3"]) == 1
