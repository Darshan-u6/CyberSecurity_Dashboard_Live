import pytest
from datetime import datetime, timedelta, timezone
from jose import jwt
from freezegun import freeze_time

from main import create_access_token, SECRET_KEY, ALGORITHM

def test_create_access_token_with_expires_delta():
    # Arrange
    data = {"sub": "testuser", "role": "admin"}
    expires_delta = timedelta(days=30)

    with freeze_time("2024-01-01 12:00:00"):
        # Act
        token = create_access_token(data, expires_delta=expires_delta)

        # Assert
        decoded_payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        assert decoded_payload.get("sub") == "testuser"
        assert decoded_payload.get("role") == "admin"

        # 30 days from 2024-01-01 12:00:00 is 2024-01-31 12:00:00 UTC
        expected_expiry = datetime(2024, 1, 31, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        assert decoded_payload.get("exp") == expected_expiry

def test_create_access_token_without_expires_delta():
    # Arrange
    data = {"sub": "testuser2", "role": "user"}

    with freeze_time("2024-01-01 12:00:00"):
        # Act
        token = create_access_token(data)

        # Assert
        decoded_payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        assert decoded_payload.get("sub") == "testuser2"
        assert decoded_payload.get("role") == "user"

        # 15 minutes from 2024-01-01 12:00:00 is 2024-01-01 12:15:00 UTC
        expected_expiry = datetime(2024, 1, 1, 12, 15, 0, tzinfo=timezone.utc).timestamp()
        assert decoded_payload.get("exp") == expected_expiry

def test_create_access_token_payload_preservation():
    # Arrange
    data = {
        "sub": "user3",
        "custom_claim": "custom_value",
        "numeric_claim": 123
    }

    with freeze_time("2024-01-01 12:00:00"):
        # Act
        token = create_access_token(data)

        # Assert
        decoded_payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        assert decoded_payload.get("sub") == "user3"
        assert decoded_payload.get("custom_claim") == "custom_value"
        assert decoded_payload.get("numeric_claim") == 123
        assert "exp" in decoded_payload
