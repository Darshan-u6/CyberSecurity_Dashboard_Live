import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from unittest.mock import patch, MagicMock
from main import run_command

@patch('main.subprocess.run')
def test_run_command_success(mock_run):
    mock_result = MagicMock()
    mock_result.stdout = "Command output"
    mock_result.stderr = ""
    mock_run.return_value = mock_result

    cmd_list = ["echo", "test"]
    result = run_command(cmd_list)

    mock_run.assert_called_once_with(cmd_list, capture_output=True, text=True, timeout=300)
    assert result == "Command output"

@patch('main.subprocess.run')
def test_run_command_with_stderr(mock_run):
    mock_result = MagicMock()
    mock_result.stdout = "Standard output\n"
    mock_result.stderr = "Standard error"
    mock_run.return_value = mock_result

    cmd_list = ["some_command"]
    result = run_command(cmd_list)

    mock_run.assert_called_once_with(cmd_list, capture_output=True, text=True, timeout=300)
    assert result == "Standard output\nStandard error"

@patch('main.subprocess.run')
def test_run_command_exception(mock_run):
    mock_run.side_effect = Exception("Command failed")

    cmd_list = ["invalid_command"]
    result = run_command(cmd_list)

    mock_run.assert_called_once_with(cmd_list, capture_output=True, text=True, timeout=300)
    assert result == "Error running command: Command failed"
