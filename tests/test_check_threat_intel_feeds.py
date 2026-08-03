import os
import time
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock

import pytest

from main import check_threat_intel_feeds


@pytest.fixture(autouse=True)
def isolate_file_system(tmp_path, monkeypatch):
    """Ensure that all tests run in an isolated temporary directory to avoid
    touching the real 'threat_feed_cache.txt'."""
    monkeypatch.chdir(tmp_path)


def test_cache_miss_request_success_target_found():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "# comments\n127.0.0.1\tmalicious.com\n"

    with patch("main.requests.get", return_value=mock_response) as mock_get:
        findings = check_threat_intel_feeds("malicious.com")

        mock_get.assert_called_once_with("https://urlhaus.abuse.ch/downloads/hostfile/", timeout=10)
        assert len(findings) == 1
        assert findings[0]["severity"] == "Critical"
        assert "URLHaus Blocklist" in findings[0]["message"]

        # Verify cache file was created
        assert os.path.exists("threat_feed_cache.txt")
        with open("threat_feed_cache.txt", "r") as f:
            assert f.read() == mock_response.text


def test_cache_miss_request_success_target_not_found():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "127.0.0.1\tother.com\n"

    with patch("main.requests.get", return_value=mock_response) as mock_get:
        findings = check_threat_intel_feeds("malicious.com")

        mock_get.assert_called_once()
        assert len(findings) == 1
        assert findings[0]["severity"] == "Low"
        assert "Clean Reputation" in findings[0]["message"]


def test_cache_fresh_no_request_made():
    # Create fresh cache
    with open("threat_feed_cache.txt", "w") as f:
        f.write("127.0.0.1\tmalicious.com\n")

    with patch("main.requests.get") as mock_get:
        findings = check_threat_intel_feeds("malicious.com")

        mock_get.assert_not_called()
        assert len(findings) == 1
        assert findings[0]["severity"] == "Critical"


def test_cache_stale_request_made():
    # Create stale cache
    with open("threat_feed_cache.txt", "w") as f:
        f.write("127.0.0.1\told.com\n")

    # Make it 25 hours old
    stale_time = time.time() - (25 * 3600)
    os.utime("threat_feed_cache.txt", (stale_time, stale_time))

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.text = "127.0.0.1\tmalicious.com\n"

    with patch("main.requests.get", return_value=mock_response) as mock_get:
        findings = check_threat_intel_feeds("malicious.com")

        mock_get.assert_called_once()
        assert len(findings) == 1
        assert findings[0]["severity"] == "Critical"


def test_request_exception_handled():
    with patch("main.requests.get", side_effect=Exception("Network error")):
        findings = check_threat_intel_feeds("malicious.com")

        assert len(findings) == 1
        assert findings[0]["severity"] == "Low"
        assert "Clean Reputation" in findings[0]["message"]


def test_general_exception_handled():
    with patch("main.os.path.exists", side_effect=Exception("Mocked IO Error")):
        findings = check_threat_intel_feeds("malicious.com")

        assert len(findings) == 2
        assert findings[0]["severity"] == "Info"
        assert "Feed Lookup Error: Mocked IO Error" in findings[0]["message"]

        assert findings[1]["severity"] == "Low"
        assert "Clean Reputation" in findings[1]["message"]
