"""Tests for the grouped Config: flat attribute access and prompt text are unchanged."""

import dataclasses
import os

import config
import pytest

FLAT_FIELDS = [
    "slack_bot_credential",
    "slack_app_credential",
    "opencode_api_key",
    "channel",
    "model",
    "api_base",
    "max_output",
    "command_timeout",
    "max_history",
    "github_repo",
    "idle_mention_user",
    "idle_interval",
    "prometheus_url",
    "alertmanager_url",
    "alert_poll_interval",
    "alert_cooldown_hours",
    "alert_cooldown_seconds",
    "alert_max_rounds",
    "alert_investigation_timeout",
    "server_hostname",
    "server_domain",
    "alert_channels",
    "alert_channel_ids",
    "channel_id_to_category",
    "personality_file",
    "ansible_dir",
    "knowledge_db_path",
    "kb_retention_days",
    "kb_context_limit",
    "kb_max_rows",
    "audit_channel",
    "digest_enabled",
    "digest_hour",
]


@pytest.fixture(name="cfg")
def fixture_cfg(monkeypatch):
    """A Config loaded from a known environment."""
    for name in [n for n in os.environ if n.startswith("FIO_BOT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "bot")
    monkeypatch.setenv("SLACK_APP_TOKEN", "app")
    monkeypatch.setenv("OPENCODE_ZEN_API_KEY", "key")
    monkeypatch.setenv("FIO_BOT_SERVER_DOMAIN", "example.com")
    return config.load()


def test_every_flat_field_is_readable(cfg):
    """All 33 original flat settings are still readable on Config."""
    assert len(FLAT_FIELDS) == 33
    for name in FLAT_FIELDS:
        getattr(cfg, name)


def test_defaults_match_previous_values(cfg):
    """Default values are the same as before the grouping."""
    assert cfg.channel == "C0BJLKJG9U1"
    assert cfg.model == "big-pickle"
    assert cfg.api_base == "https://opencode.ai/zen/v1"
    assert cfg.max_output == 3000
    assert cfg.command_timeout == 30
    assert cfg.max_history == 20
    assert cfg.github_repo == "dmzoneill/ansible-feeditout-com"
    assert cfg.idle_interval == 21600
    assert cfg.prometheus_url == "http://localhost:9090"
    assert cfg.alertmanager_url == "http://localhost:9093"
    assert cfg.alert_poll_interval == 60
    assert cfg.alert_cooldown_hours == 4
    assert cfg.alert_cooldown_seconds == 4 * 3600
    assert cfg.alert_max_rounds == 3
    assert cfg.alert_investigation_timeout == 20
    assert cfg.server_hostname == "feeditout"
    assert cfg.personality_file == "/etc/fio-bot/.fio-bot-personality"
    assert cfg.ansible_dir == "/opt/ansible"
    assert cfg.knowledge_db_path == "/opt/fio-bot/knowledge.db"
    assert cfg.kb_retention_days == 180
    assert cfg.digest_enabled is True
    assert cfg.digest_hour == 8
    assert cfg.slack_bot_credential == "bot"
    assert cfg.slack_app_credential == "app"
    assert cfg.opencode_api_key == "key"


def test_env_overrides_reach_groups(monkeypatch, cfg):
    """Environment overrides land in the owning settings group."""
    monkeypatch.setenv("FIO_BOT_ALERT_INVESTIGATION_TIMEOUT", "33")
    monkeypatch.setenv("FIO_BOT_DIGEST_ENABLED", "false")
    loaded = config.load()
    assert loaded.alert_investigation_timeout == 33
    assert loaded.monitoring.alert_investigation_timeout == 33
    assert loaded.digest_enabled is False
    assert cfg.digest_enabled is True


def test_flat_writes_update_group(cfg, tmp_path):
    """Assigning a flat attribute writes through to the settings group."""
    personality = str(tmp_path / "personality")
    cfg.alert_channels = {"alerts": "C1"}
    cfg.alert_channel_ids = set(cfg.alert_channels.values())
    cfg.channel_id_to_category = {"C1": "alerts"}
    cfg.personality_file = personality
    assert cfg.server.alert_channels == {"alerts": "C1"}
    assert cfg.server.alert_channel_ids == {"C1"}
    assert cfg.server.channel_id_to_category == {"C1": "alerts"}
    assert cfg.runtime.personality_file == personality


def test_group_writes_visible_flat(cfg):
    """Writing on a group is visible through the flat attribute."""
    cfg.slack.channel = "C42"
    assert cfg.channel == "C42"


def test_unknown_attribute_raises(cfg):
    """Unknown attributes still raise AttributeError."""
    with pytest.raises(AttributeError):
        _ = cfg.does_not_exist
    cfg.extra = 1
    assert cfg.extra == 1


def test_groups_are_within_attribute_limits():
    """Config and each settings group declare at most 7 fields."""
    for cls in (config.Config, *config.SETTINGS_GROUPS):
        assert len(dataclasses.fields(cls)) <= 7, cls.__name__


def test_prompts_keep_their_text(cfg):
    """Prompt builders produce the expected fixed text around config values."""
    system = config.system_prompt(cfg)
    assert system.startswith(
        "You are FIO Bot, a ChatOps assistant running on a web server"
        # split for line length
        " called feeditout.\n"
    )
    assert "8. NEVER predict or assume command output." in system
    assert "gh issue create --repo dmzoneill/ansible-feeditout-com " in system
    assert "The server hostname is feeditout.example.com.\n" in system
    monitoring = config.monitoring_reference(cfg)
    expected = "You have access to Prometheus (http://localhost:9090)"
    expected += " and Alertmanager (http://localhost:9093).\n"
    assert expected in monitoring
    assert "Available channels: \n" in monitoring
    investigation = config.alert_investigation_prompt(cfg)
    assert investigation.startswith(
        "You are FIO Bot investigating a firing alert on the web server feeditout.example.com.\n"
    )
    assert "{max_rounds}" in investigation
    assert investigation.endswith("CURRENT ALERT:\n{alert_context}\n")
