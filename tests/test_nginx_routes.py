"""The managed Nginx site exposes the relay and every proxy route."""

from __future__ import annotations

from pathlib import Path

from deizzen import nginx
from deizzen.config import Config
from deizzen.paths import Paths


def config(tmp_path: Path) -> Config:
    return Config(
        paths=Paths(
            config_file=tmp_path / "deizzen.yaml",
            state_dir=tmp_path / "state",
            secrets_dir=tmp_path / "secrets",
        ),
        primary_domain="panel.example.com",
        nginx_enabled=True,
        nginx_binary=tmp_path / "nginx",
        nginx_config=tmp_path / "nginx.conf",
        nginx_site_dir=tmp_path / "sites-available",
        nginx_enabled_dir=tmp_path / "sites-enabled",
        nginx_tls_cert=tmp_path / "fullchain.pem",
        nginx_tls_key=tmp_path / "privkey.pem",
        xray_tls_cert=tmp_path / "fullchain.pem",
        xray_tls_key=tmp_path / "privkey.pem",
        nginx_port=443,
        ssh_ws_port=80,
        ssh_ws_listener_port=10022,
        xray_vless_port=8444,
        xray_vmess_port=8445,
        xray_trojan_port=8443,
    )


def test_the_site_routes_the_relay_and_all_three_protocols(tmp_path: Path) -> None:
    settings = nginx.NginxSettings.from_config(config(tmp_path))
    text = nginx.render_site(settings)
    assert "listen 443 ssl http2;" in text
    assert "server_name panel.example.com;" in text
    assert "location = /orbit {" in text
    assert "proxy_pass http://127.0.0.1:80;" in text
    assert "location = /vless {" in text
    assert "proxy_pass https://127.0.0.1:8444;" in text
    assert "location = /vmess {" in text
    assert "proxy_pass https://127.0.0.1:8445;" in text
    assert "location = /trojan {" in text
    assert "proxy_pass https://127.0.0.1:8443;" in text
    assert "location / {" in text and "return 404;" in text
    assert "proxy_set_header Upgrade $http_upgrade;" in text
    assert "proxy_read_timeout 3600s;" in text


def test_a_plain_http_nginx_listener_has_no_tls_assumptions(tmp_path: Path) -> None:
    settings = nginx.NginxSettings(
        domain="panel.example.com",
        public_port=8080,
        relay_port=80,
        relay_host="127.0.0.1",
        path="/",
        site=tmp_path / "site.conf",
        enabled=tmp_path / "enabled.conf",
        nginx_config=tmp_path / "nginx.conf",
        nginx_binary=tmp_path / "nginx",
        cert=None,
        key=None,
        protocol_routes=(("/vless", 8444, False),),
    )
    text = nginx.render_site(settings)
    assert "listen 8080;" in text
    assert "ssl_certificate" not in text
    assert "proxy_pass http://127.0.0.1:8444;" in text
