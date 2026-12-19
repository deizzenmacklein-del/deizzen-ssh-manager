"""Configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from deizzen.config import Config
from deizzen.errors import ConfigError


def write_config(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_when_no_file_exists(tmp_path: Path) -> None:
    config = Config.load(tmp_path / "deizzen.yaml", environ={})
    assert config.primary_domain is None
    assert config.timezone == "UTC"
    assert config.environment == "lab"
    assert config.dry_run is False
    assert any("no configuration file" in warning for warning in config.warnings)


def test_loads_every_supported_key(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "primary_domain: Panel.Example.com\n"
        "payload_host: cdn.example.com\n"
        "ssh_port: 2222\n"
        "ssh_ws_port: 80\n"
        "timezone: Europe/Berlin\n"
        "environment: staging\n"
        "dry_run: true\n",
    )
    config = Config.load(path, environ={})
    assert config.primary_domain == "panel.example.com"
    assert config.payload_host == "cdn.example.com"
    assert config.ssh_port == 2222
    assert config.ssh_ws_port == 80
    assert config.timezone == "Europe/Berlin"
    assert config.environment == "staging"
    assert config.dry_run is True
    assert config.paths.limits_file.name == "deizzen.conf"
    assert config.paths.pam_dir.name == "pam.d"


def test_unknown_key_is_an_error(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "dryrun: true\n")
    with pytest.raises(ConfigError, match="unknown configuration key"):
        Config.load(path, environ={})


def test_invalid_port_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "ssh_port: 70000\n")
    with pytest.raises(ConfigError, match="65535"):
        Config.load(path, environ={})


def test_invalid_domain_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "primary_domain: not a domain\n")
    with pytest.raises(ConfigError, match="primary_domain"):
        Config.load(path, environ={})


def test_invalid_environment_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "environment: production-ish\n")
    with pytest.raises(ConfigError, match="environment"):
        Config.load(path, environ={})


def test_invalid_timezone_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "timezone: Mars/Olympus\n")
    with pytest.raises(ConfigError, match="timezone"):
        Config.load(path, environ={})


def test_payload_host_falls_back_to_primary_domain(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "primary_domain: panel.example.com\n")
    config = Config.load(path, environ={})
    assert config.effective_payload_host == "panel.example.com"


def test_database_path_can_come_from_the_environment(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "primary_domain: panel.example.com\n")
    override = tmp_path / "elsewhere.db"
    config = Config.load(path, environ={"DEIZZEN_DB": str(override)})
    assert config.db_file == override


def test_login_limit_paths_can_be_redirected(tmp_path: Path) -> None:
    limits = tmp_path / "limits" / "deizzen.conf"
    pam = tmp_path / "pam.d"
    path = write_config(tmp_path / "deizzen.yaml", f"limits_file: {limits}\npam_dir: {pam}\n")
    config = Config.load(path, environ={})
    assert config.paths.limits_file == limits
    assert config.paths.pam_dir == pam


def test_limits_file_must_use_the_conf_suffix(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "limits_file: /etc/passwd\n")
    with pytest.raises(ConfigError, match="\\.conf"):
        Config.load(path, environ={})


def test_sshd_config_path_can_be_redirected(tmp_path: Path) -> None:
    target = tmp_path / "sshd_config"
    path = write_config(tmp_path / "deizzen.yaml", f"sshd_config_path: {target}\n")
    config = Config.load(path, environ={})
    assert config.paths.sshd_config == target


def test_to_mapping_hides_nothing_secret_and_lists_settings(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "primary_domain: panel.example.com\n")
    mapping = Config.load(path, environ={}).to_mapping()
    assert mapping["primary_domain"] == "panel.example.com"
    assert set(mapping) == {
        "primary_domain",
        "payload_host",
        "ssh_port",
        "ssh_ws_port",
        "ssh_ws_listener_port",
        "ssh_ws_relay_port",
        "ssh_ws_bind",
        "ssh_ws_path",
        "tunnel_only_accounts",
        "tunnel_group",
        "udpgw_port",
        "acme_webroot",
        "dropbear_binary",
        "dropbear_keygen",
        "dropbear_port",
        "dropbear_bind",
        "dropbear_unit",
        "dropbear_key_dir",
        "welcome_message",
        "nginx_enabled",
        "nginx_binary",
        "nginx_config",
        "nginx_site_dir",
        "nginx_enabled_dir",
        "nginx_site_name",
        "nginx_port",
        "nginx_tls_cert",
        "nginx_tls_key",
        "timezone",
        "environment",
        "dry_run",
        "database_path",
        "sshd_config_path",
        "limits_file",
        "pam_dir",
        "utmp_file",
        "quota_warn_percent",
        "quota_alert_percent",
        "quota_enforcement",
        "sampling_enabled",
        "sampling_interval_seconds",
        "maintenance_time",
        "xray_binary",
        "xray_config",
        "xray_api",
        "xray_unit",
        "xray_trojan_port",
        "xray_vless_port",
        "xray_vmess_port",
        "xray_trojan_tag",
        "xray_vless_tag",
        "xray_vmess_tag",
        "xray_tls_cert",
        "xray_tls_key",
        "xray_ws_path",
        "xray_vless_path",
        "xray_vmess_path",
        "xray_trojan_path",
        "xray_domain_strategy",
    }


# --------------------------------------------------------------------------- #
# Quota settings
# --------------------------------------------------------------------------- #


def test_quota_defaults(tmp_path: Path) -> None:
    config = Config.load(tmp_path / "deizzen.yaml", environ={})
    assert config.quota_warn_percent == 80
    assert config.quota_alert_percent == 90
    assert config.quota_enforcement is True


def test_quota_settings_are_read(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "quota_warn_percent: 70\nquota_alert_percent: 95\nquota_enforcement: false\n",
    )
    config = Config.load(path, environ={})
    assert config.quota_warn_percent == 70
    assert config.quota_alert_percent == 95
    assert config.quota_enforcement is False


def test_warning_threshold_must_be_below_the_alert(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml", "quota_warn_percent: 95\nquota_alert_percent: 90\n"
    )
    with pytest.raises(ConfigError, match="quota_warn_percent must be lower"):
        Config.load(path, environ={})


@pytest.mark.parametrize("value", ["0", "100", "-5", "many"])
def test_quota_percentages_are_validated(tmp_path: Path, value: str) -> None:
    path = write_config(tmp_path / "deizzen.yaml", f"quota_warn_percent: {value}\n")
    with pytest.raises(ConfigError, match="quota_warn_percent"):
        Config.load(path, environ={})


def test_quota_enforcement_must_be_a_boolean(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "quota_enforcement: yes please\n")
    with pytest.raises(ConfigError, match="quota_enforcement must be true or false"):
        Config.load(path, environ={})


# --------------------------------------------------------------------------- #
# SSH-WebSocket transport split
# --------------------------------------------------------------------------- #


def test_ssh_ws_listener_port_is_loaded_and_exposed(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "ssh_port: 22\nssh_ws_port: 80\nssh_ws_listener_port: 10022\n",
    )
    config = Config.load(path, environ={})
    assert config.ssh_ws_listener_port == 10022
    assert config.to_mapping()["ssh_ws_listener_port"] == 10022


def test_a_relay_port_without_a_dedicated_listener_warns(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "ssh_ws_port: 80\n")
    config = Config.load(path, environ={})
    assert any("ssh_ws_listener_port is not" in warning for warning in config.warnings)


def test_the_websocket_listener_must_differ_from_the_ssh_port(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "ssh_port: 22\nssh_ws_port: 80\nssh_ws_listener_port: 22\n",
    )
    with pytest.raises(ConfigError, match="must differ from ssh_port"):
        Config.load(path, environ={})


# --------------------------------------------------------------------------- #
# Scheduled automation
# --------------------------------------------------------------------------- #


def test_schedule_defaults(tmp_path: Path) -> None:
    config = Config.load(tmp_path / "deizzen.yaml", environ={})
    assert config.sampling_enabled is True
    assert config.sampling_interval_seconds == 60
    assert config.maintenance_time == "00:15"


def test_schedule_settings_are_read_and_normalised(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "sampling_enabled: false\nsampling_interval_seconds: 300\nmaintenance_time: 1:05\n",
    )
    config = Config.load(path, environ={})
    assert config.sampling_enabled is False
    assert config.sampling_interval_seconds == 300
    assert config.maintenance_time == "01:05"


@pytest.mark.parametrize("value", ["10", "90", "3601", "sixty"])
def test_sampling_interval_is_validated(tmp_path: Path, value: str) -> None:
    path = write_config(tmp_path / "deizzen.yaml", f"sampling_interval_seconds: {value}\n")
    with pytest.raises(ConfigError, match="sampling_interval_seconds"):
        Config.load(path, environ={})


@pytest.mark.parametrize("value", ["24:00", "noon", "12:60"])
def test_maintenance_time_is_validated(tmp_path: Path, value: str) -> None:
    path = write_config(tmp_path / "deizzen.yaml", f"maintenance_time: {value!r}\n")
    with pytest.raises(ConfigError, match="maintenance_time"):
        Config.load(path, environ={})


def test_systemd_unit_directory_can_be_redirected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "primary_domain: panel.example.com\n")
    systemd = tmp_path / "systemd"
    config = Config.load(path, environ={"DEIZZEN_SYSTEMD_DIR": str(systemd)})
    assert config.paths.systemd_dir == systemd


# --------------------------------------------------------------------------- #
# Phase 8: relay, Nginx and welcome banner settings
# --------------------------------------------------------------------------- #


def test_relay_settings_are_loaded(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "ssh_ws_port: 443\n"
        "ssh_ws_listener_port: 10022\n"
        "ssh_ws_relay_port: 10080\n"
        "ssh_ws_bind: 127.0.0.1\n"
        "ssh_ws_path: /orbit\n",
    )
    config = Config.load(path, environ={})
    assert config.ssh_ws_relay_port == 10080
    assert config.ssh_ws_bind == "127.0.0.1"
    assert config.ssh_ws_path == "/orbit"


@pytest.mark.parametrize("value", ["not-an-ip", "localhost", "999.1.1.1"])
def test_relay_bind_must_be_an_ip(tmp_path: Path, value: str) -> None:
    path = write_config(tmp_path / "deizzen.yaml", f"ssh_ws_bind: {value}\n")
    with pytest.raises(ConfigError, match="ssh_ws_bind"):
        Config.load(path, environ={})


def test_nginx_allows_a_public_relay_behind_the_tls_front_end(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "nginx_enabled: true\nssh_ws_port: 80\nssh_ws_listener_port: 10022\n"
        "nginx_port: 443\nnginx_tls_cert: /etc/deizzen/tls/fullchain.pem\n"
        "nginx_tls_key: /etc/deizzen/tls/privkey.pem\n",
    )
    config = Config.load(path, environ={})
    assert config.ssh_ws_bind == "0.0.0.0"
    assert config.nginx_port == 443
    # Nginx and the relay must never be asked to bind the same port.
    path = write_config(
        tmp_path / "other.yaml",
        "nginx_enabled: true\nssh_ws_port: 443\nssh_ws_listener_port: 10022\n"
        "nginx_port: 443\nnginx_tls_cert: /etc/cert.pem\nnginx_tls_key: /etc/key.pem\n",
    )
    with pytest.raises(ConfigError, match="must differ"):
        Config.load(path, environ={})


def test_nginx_443_requires_a_certificate(tmp_path: Path) -> None:
    path = write_config(
        tmp_path / "deizzen.yaml",
        "nginx_enabled: true\nssh_ws_port: 443\nssh_ws_relay_port: 10080\n"
        "ssh_ws_listener_port: 10022\nssh_ws_bind: 127.0.0.1\n",
    )
    with pytest.raises(ConfigError, match="nginx_tls_cert"):
        Config.load(path, environ={})


def test_welcome_message_is_loaded_and_rejects_control_characters(tmp_path: Path) -> None:
    path = write_config(tmp_path / "deizzen.yaml", "welcome_message: |\n  hello {server}\n")
    assert Config.load(path, environ={}).welcome_message == "hello {server}\n"
    path = write_config(tmp_path / "deizzen.yaml", 'welcome_message: "bad \\u0000 text"\n')
    with pytest.raises(ConfigError, match="welcome_message"):
        Config.load(path, environ={})
