"""Shell command execution and Slack file uploads."""

import importlib
import logging
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

SlackClientError = importlib.import_module("slack_sdk.errors").SlackClientError

log = logging.getLogger("fio-bot")

SCRIPT_BIN = shutil.which("script") or "script"

# Errors subprocess.run can raise for a shell command: a missing executable or
# PTY failure (OSError), undecodable output or bad arguments (ValueError) and
# subprocess failures such as timeouts (SubprocessError).
COMMAND_ERRORS = (OSError, ValueError, subprocess.SubprocessError)
# Errors the Slack client raises while uploading (SlackClientError), plus file
# and network failures (OSError) and invalid arguments (ValueError).
UPLOAD_ERRORS = (SlackClientError, OSError, ValueError)


def execute_command(cmd, timeout=30, max_output=3000):
    """Run cmd in a PTY via script(1) and return (output, exit_code).

    Failures are reported in the output text with exit code -1.
    """
    log.info("EXEC: %s", cmd)
    try:
        result = subprocess.run(
            [SCRIPT_BIN, "-qefc", cmd, "/dev/null"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        output = result.stdout
        if result.stderr:
            output += "\n" + result.stderr
        output = output.strip()
        if len(output) > max_output:
            output = output[:max_output] + f"\n... (truncated, {len(output)} total chars)"
        if not output:
            output = "(no output)"
        return output, result.returncode
    except subprocess.TimeoutExpired:
        return f"(command timed out after {timeout}s)", -1
    except COMMAND_ERRORS as e:
        return f"(error: {e})", -1


@dataclass
class UploadSpec:
    """What to upload to a Slack thread: a file on disk or inline content."""

    file_path: str | None = None
    content: str | None = None
    filename: str | None = None
    title: str | None = None


def _upload_from_path(client, channel, thread_ts, spec):
    """Upload the file at spec.file_path and return the Slack API response."""
    p = Path(spec.file_path)
    return client.files_upload_v2(
        channel=channel,
        thread_ts=thread_ts,
        file=spec.file_path,
        filename=spec.filename or p.name,
        title=spec.title or p.name,
    )


def _upload_content(client, channel, thread_ts, spec):
    """Upload spec.content as a snippet and return the Slack API response."""
    return client.files_upload_v2(
        channel=channel,
        thread_ts=thread_ts,
        content=spec.content,
        filename=spec.filename or "snippet.txt",
        title=spec.title or spec.filename or "snippet.txt",
    )


def upload_file(client, channel, thread_ts, spec=None, **fields):
    """Upload a file or snippet to a Slack thread and return a status string.

    The upload can be given as an UploadSpec or with the keyword fields
    file_path, content, filename and title.
    """
    if spec is None:
        spec = UploadSpec(**fields)
    log.info("UPLOAD: file=%s filename=%s title=%s", spec.file_path, spec.filename, spec.title)
    try:
        if spec.file_path:
            p = Path(spec.file_path)
            if not p.exists():
                return f"File not found: {spec.file_path}"
            if p.stat().st_size > 50 * 1024 * 1024:
                return f"File too large (>50MB): {spec.file_path}"
            result = _upload_from_path(client, channel, thread_ts, spec)
        elif spec.content:
            result = _upload_content(client, channel, thread_ts, spec)
        else:
            return "No file path or content provided"

        if result.get("ok"):
            return "uploaded"
        return f"Upload failed: {result.get('error', 'unknown')}"
    except UPLOAD_ERRORS as e:
        log.error("Upload error: %s", e)
        return f"Upload error: {e}"
