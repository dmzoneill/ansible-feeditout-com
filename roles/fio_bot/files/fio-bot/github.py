"""GitHub issue management via the gh CLI."""

import json
import logging
import re
import shutil
import subprocess
from datetime import datetime, timezone

from executor import execute_command

log = logging.getLogger("fio-bot")

GH_BIN = shutil.which("gh") or "gh"


def _gh_json(args):
    """Run gh with JSON output, bypassing the PTY wrapper that corrupts JSON."""
    try:
        result = subprocess.run(
            [GH_BIN] + args,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            log.warning("gh exited %d: %s", result.returncode, result.stderr.strip())
            return None
        return json.loads(result.stdout) if result.stdout.strip() else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        log.warning("gh JSON call failed: %s", exc)
        return None


def search_existing_issue(repo, alertname):
    """Return (number, url) of the open alert issue matching alertname, or None."""
    bare_name = re.sub(r"^\*?Alert:\*?\s*", "", alertname).strip()
    bare_name = re.sub(r"\s*—.*$", "", bare_name).strip()
    prefix = f"[ALERT] {bare_name}"
    issues = _gh_json(
        [
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
            "--label",
            "alert",
            "--json",
            "number,url,title",
            "--limit",
            "100",
        ]
    )
    if not issues:
        return None
    for issue in issues:
        if issue.get("title", "").startswith(prefix):
            return (issue["number"], issue["url"])
    return None


def create_alert_issue(repo, alert_info):
    """Create a GitHub issue for a firing alert and return (number, url)."""
    title = f"[ALERT] {alert_info['alertname']} — {alert_info['summary']}"
    if len(title) > 256:
        title = title[:253] + "..."

    body = (
        f"## Alert Details\n\n"
        f"- **Alert:** {alert_info['alertname']}\n"
        f"- **Status:** FIRING\n"
        f"- **Severity:** {alert_info['severity']}\n"
        f"- **Instance:** {alert_info['instance']}\n"
        f"- **Category:** {alert_info['category']}\n"
        f"- **Summary:** {alert_info['summary']}\n"
    )
    if alert_info.get("description"):
        body += f"\n{alert_info['description']}\n"
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body += f"\n---\n*Auto-created by FIO Bot at {created}*\n"

    labels = f"alert,severity:{alert_info['severity']}"
    if alert_info.get("category") and alert_info["category"] != "unknown":
        labels += f",category:{alert_info['category']}"

    safe_title = title.replace("'", "'\\''")
    safe_body = body.replace("'", "'\\''")

    cmd = (
        f"gh issue create --repo {repo} --title '{safe_title}' "
        # split for line length
        f"--body '{safe_body}' --label '{labels}'"
    )
    output, _ = execute_command(cmd)

    url_match = re.search(r"(https://github\.com/\S+/issues/\d+)", output)
    if url_match:
        url = url_match.group(1)
        num_match = re.search(r"/issues/(\d+)", url)
        issue_num = int(num_match.group(1)) if num_match else 0
        return (issue_num, url)

    log.warning("Could not parse issue URL from gh output: %s", output)
    return (0, f"https://github.com/{repo}/issues")


def comment_on_issue(repo, issue_number, comment):
    """Post comment on a GitHub issue, logging an error if gh fails."""
    safe_comment = comment.replace("'", "'\\''")
    cmd = f"gh issue comment {issue_number} --repo {repo} --body '{safe_comment}'"
    output, exit_code = execute_command(cmd)
    if exit_code != 0:
        log.error("Failed to comment on issue #%s: %s", issue_number, output)


def ensure_labels(repo, alert_channels):
    """Create or update the alert, severity and per-category labels in repo."""
    labels = [
        ("alert", "d73a4a", "Auto-created alert investigation"),
        ("severity:critical", "dc3545", "Critical severity alert"),
        ("severity:warning", "ffc107", "Warning severity alert"),
    ]
    for cat in alert_channels:
        labels.append((f"category:{cat}", "0075ca", f"Alert category: {cat}"))

    for name, color, desc in labels:
        execute_command(
            f'gh label create "{name}" --color "{color}" '
            # split for line length
            f'--description "{desc}" --repo {repo} --force'
        )
