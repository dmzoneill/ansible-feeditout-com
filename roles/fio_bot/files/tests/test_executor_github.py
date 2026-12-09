"""Tests for shell execution, Slack uploads and GitHub issue helpers."""

import importlib
from unittest.mock import Mock

import executor
import github
import pytest

SlackApiError = importlib.import_module("slack_sdk.errors").SlackApiError


def test_execute_command_captures_output_and_exit_code():
    """Successful and failing commands return their output and exit code."""
    assert executor.execute_command("echo hello") == ("hello", 0)
    output, code = executor.execute_command("echo oops >&2; exit 3")
    assert "oops" in output
    assert code == 3


def test_execute_command_reports_timeout():
    """A command exceeding the timeout returns the timeout message and -1."""
    assert executor.execute_command("sleep 5", timeout=1) == ("(command timed out after 1s)", -1)


def test_execute_command_truncates_long_output():
    """Output longer than max_output is truncated with a marker."""
    output, code = executor.execute_command("seq 1 2000", max_output=100)
    assert code == 0
    assert output.startswith(output[:100])
    assert "(truncated," in output


@pytest.mark.parametrize(
    "error",
    [OSError("missing"), ValueError("bad"), executor.subprocess.SubprocessError("sub")],
)
def test_execute_command_reports_command_errors(monkeypatch, error):
    """OS, value and subprocess errors are returned as '(error: ...)' with -1."""

    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(executor.subprocess, "run", fail)
    assert executor.execute_command("anything") == (f"(error: {error})", -1)


def make_client(response=None, error=None):
    """Return a fake Slack client whose files_upload_v2 returns response or raises error."""
    client = Mock()
    if error is not None:
        client.files_upload_v2.side_effect = error
    else:
        client.files_upload_v2.return_value = response
    return client


def upload_calls(client):
    """Return the keyword arguments of each files_upload_v2 call."""
    return [call.kwargs for call in client.files_upload_v2.call_args_list]


def test_upload_file_from_path(tmp_path):
    """Uploading a path sends the file with its name as default filename and title."""
    target = tmp_path / "report.txt"
    target.write_text("data")
    client = make_client({"ok": True})
    assert executor.upload_file(client, "C1", "t1", file_path=str(target)) == "uploaded"
    assert upload_calls(client) == [
        {
            "channel": "C1",
            "thread_ts": "t1",
            "file": str(target),
            "filename": "report.txt",
            "title": "report.txt",
        }
    ]


def test_upload_file_content_with_names():
    """Uploading content sends a snippet with the given filename and title."""
    client = make_client({"ok": True})
    result = executor.upload_file(
        client,
        "C1",
        "t1",
        content="abc",
        filename="s.md",
        # split for line length
        title="Snippet",
    )
    assert result == "uploaded"
    assert upload_calls(client) == [
        {
            "channel": "C1",
            "thread_ts": "t1",
            "content": "abc",
            "filename": "s.md",
            "title": "Snippet",
        }
    ]


def test_upload_file_accepts_upload_spec():
    """An UploadSpec can be passed instead of keyword fields."""
    client = make_client({"ok": True})
    spec = executor.UploadSpec(content="abc")
    assert executor.upload_file(client, "C1", "t1", spec) == "uploaded"
    assert upload_calls(client)[0]["filename"] == "snippet.txt"


def test_upload_file_missing_and_empty(tmp_path):
    """Missing files and requests without file or content return an error string."""
    client = make_client({"ok": True})
    missing = str(tmp_path / "nope")
    result = executor.upload_file(client, "C1", "t1", file_path=missing)
    assert result == f"File not found: {missing}"
    assert executor.upload_file(client, "C1", "t1") == "No file path or content provided"
    assert not upload_calls(client)


def test_upload_file_api_failure_and_errors():
    """Slack API failures and client errors are returned as status strings."""
    client = make_client({"ok": False, "error": "invalid_auth"})
    assert executor.upload_file(client, "C1", "t1", content="x") == "Upload failed: invalid_auth"
    failing = make_client(error=SlackApiError("boom", {"error": "boom"}))
    assert executor.upload_file(failing, "C1", "t1", content="x").startswith("Upload error: boom")
    io_failing = make_client(error=OSError("disk"))
    assert executor.upload_file(io_failing, "C1", "t1", content="x") == "Upload error: disk"


def test_create_alert_issue_builds_command(monkeypatch):
    """The gh issue create command carries the title, body and labels."""
    seen = []

    def fake_exec(cmd, *_args, **_kwargs):
        seen.append(cmd)
        return "https://github.com/o/r/issues/42", 0

    monkeypatch.setattr(github, "execute_command", fake_exec)
    info = {
        "alertname": "Disk",
        "summary": "Disk full",
        "severity": "critical",
        "instance": "h1",
        "category": "storage",
        "description": "it's full",
    }
    assert github.create_alert_issue("o/r", info) == (42, "https://github.com/o/r/issues/42")
    cmd = seen[0]
    prefix = "gh issue create --repo o/r --title '[ALERT] Disk — Disk full'"
    assert cmd.startswith(prefix + " --body '## Alert Details")
    assert "it'\\''s full" in cmd
    assert cmd.endswith("--label 'alert,severity:critical,category:storage'")


def test_ensure_labels_builds_commands(monkeypatch):
    """ensure_labels creates the base labels plus one per alert category."""
    seen = []
    monkeypatch.setattr(github, "execute_command", lambda cmd, *a, **k: seen.append(cmd) or ("", 0))
    github.ensure_labels("o/r", ["storage"])
    assert len(seen) == 4
    expected = 'gh label create "alert" --color "d73a4a"'
    expected += ' --description "Auto-created alert investigation" --repo o/r --force'
    assert seen[0] == expected
    assert seen[3].startswith('gh label create "category:storage" --color "0075ca"')
