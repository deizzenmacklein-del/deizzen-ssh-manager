"""The shell entry point keeps the one-question installation contract."""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_installer_asks_only_for_the_domain() -> None:
    text = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    prompts = [line for line in text.splitlines() if "read -r -p" in line]
    assert len(prompts) == 1
    assert "Enter your server domain" in prompts[0]
    assert "[Y/n]" not in text


def test_installer_installs_every_runtime_package_and_component() -> None:
    text = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    for package in (
        "python3-venv",
        "sqlite3",
        "openssh-server",
        "nginx",
        "fail2ban",
        "certbot",
        "dropbear-bin",
    ):
        assert package in text
    assert "SETUP_ARGS+=(--all)" in text


def test_installer_installs_component_packages_even_when_base_preflight_passes() -> None:
    """nginx, fail2ban, certbot and dropbear-bin are not base preflight checks.

    A host can pass the base preflight while every optional component package
    is absent; the installer must still install them.
    """
    import re

    text = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert "Install the selected packages on every run" in text
    assert "dpkg-query" in text
    assert re.search(
        r'if \[\[ "\$\{INSTALL_PACKAGES\}" -eq 1 \]\]; then\s+install_packages',
        text,
    )


def test_installer_removes_only_the_stock_nginx_default_site() -> None:
    """The relay owns port 80, but a customised default site is not ours to remove."""
    text = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert "readlink -f /etc/nginx/sites-enabled/default" in text
    assert '== "/etc/nginx/sites-available/default"' in text
    assert "default_server" in text
    assert "/var/www/html" in text
