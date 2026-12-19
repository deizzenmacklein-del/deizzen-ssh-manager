"""Bootstrap certificate generation for a host without a public DNS record."""

from __future__ import annotations

from pathlib import Path

from deizzen import certificates
from deizzen.config import Config
from deizzen.nginx import check_tls
from deizzen.paths import Paths
from deizzen.run import SubprocessRunner


def config(tmp_path: Path) -> Config:
    return Config(
        paths=Paths(
            config_file=tmp_path / "etc" / "deizzen.yaml",
            state_dir=tmp_path / "state",
            secrets_dir=tmp_path / "secrets",
        )
    )


def test_a_self_signed_pair_is_created_where_the_engine_can_read_it(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    cfg.paths.config_file.parent.mkdir(parents=True)
    publication = certificates.ensure_self_signed(
        cfg, SubprocessRunner(), domain="panel.example.com"
    )
    assert publication.cert.is_file() and publication.key.is_file()
    assert publication.key.stat().st_mode & 0o777 == 0o640
    assert publication.cert.stat().st_mode & 0o777 == 0o644
    reading = check_tls(publication.cert, publication.key, SubprocessRunner())
    assert reading.available and reading.key_matches is True


def test_an_existing_published_pair_is_never_overwritten(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    directory = cfg.paths.config_file.parent / "tls"
    directory.mkdir(parents=True)
    (directory / "fullchain.pem").write_text("existing", encoding="utf-8")
    (directory / "privkey.pem").write_text("existing", encoding="utf-8")
    publication = certificates.ensure_self_signed(cfg, SubprocessRunner(), domain="x.test")
    assert publication.cert.read_text(encoding="utf-8") == "existing"
