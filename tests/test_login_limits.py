"""PAM maxlogins management: enforcement detection and the managed file block."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from deizzen.errors import LimitError, ValidationError
from deizzen.login_limits import (
    BLOCK_BEGIN,
    BLOCK_END,
    LoginLimitStore,
    inspect_pam_limits,
)

PAM_SSH_WITH_LIMITS = """\
#%PAM-1.0
auth       required   pam_unix.so
session    required   pam_limits.so
session    required   pam_unix.so
"""

#: The real Ubuntu 22.04/24.04 ``openssh-server`` sshd stack, shortened to the
#: lines that matter: a flat ``@include`` plus the package's own limits rule.
PAM_SSH_UBUNTU = """\
#%PAM-1.0
@include common-auth
account    required     pam_nologin.so
@include common-account
session    required     pam_loginuid.so
@include common-session
session    required     pam_limits.so
"""

#: The Red Hat style outer file: the include carries its own line type.
PAM_SSH_REDHAT = """\
#%PAM-1.0
auth       substack     password-auth
account    include      password-auth
session    include      password-auth
"""


@pytest.fixture
def pam_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "pam.d"
    directory.mkdir()
    (directory / "sshd").write_text(PAM_SSH_WITH_LIMITS, encoding="utf-8")
    return directory


@pytest.fixture
def limits_file(tmp_path: Path) -> Path:
    return tmp_path / "security" / "limits.d" / "deizzen.conf"


def utmp_at(directory: Path) -> Path:
    """Create the file ``pam_limits`` counts sessions in, inside ``directory``."""
    path = directory / "utmp"
    path.touch()
    return path


def store(limits_file: Path, pam_dir: Path, dry_run: bool = False) -> LoginLimitStore:
    return LoginLimitStore(limits_file, pam_dir, dry_run=dry_run, utmp_file=utmp_at(pam_dir))


class TestPamDetection:
    def test_direct_session_rule_counts(self, pam_dir: Path) -> None:
        support = inspect_pam_limits(pam_dir, utmp_at(pam_dir))
        assert support.enforced is True
        assert "pam_limits.so" in support.detail
        assert support.remedy == ""

    def test_include_is_followed(self, tmp_path: Path) -> None:
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text("@include common-session\n", encoding="utf-8")
        (directory / "common-session").write_text(
            "session required pam_limits.so\n", encoding="utf-8"
        )
        assert inspect_pam_limits(directory, utmp_at(directory)).enforced is True

    def test_ubuntu_shipped_stack_counts(self, tmp_path: Path) -> None:
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text(PAM_SSH_UBUNTU, encoding="utf-8")
        for name in ("common-auth", "common-account", "common-session"):
            (directory / name).write_text("session required pam_unix.so\n", encoding="utf-8")
        assert inspect_pam_limits(directory, utmp_at(directory)).enforced is True

    def test_ubuntu_stack_without_the_limits_line_is_not_enforced(self, tmp_path: Path) -> None:
        """``common-session`` does not carry pam_limits; the sshd file does."""
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text(
            PAM_SSH_UBUNTU.replace("session    required     pam_limits.so\n", ""),
            encoding="utf-8",
        )
        (directory / "common-session").write_text(
            "session required pam_unix.so\n", encoding="utf-8"
        )
        support = inspect_pam_limits(directory, utmp_at(directory))
        assert support.enforced is False
        assert "session required pam_limits.so" in support.remedy

    def test_typed_include_is_followed(self, tmp_path: Path) -> None:
        """Red Hat style: ``session include password-auth``."""
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text(PAM_SSH_REDHAT, encoding="utf-8")
        (directory / "password-auth").write_text(
            "session     required      pam_limits.so\n", encoding="utf-8"
        )
        support = inspect_pam_limits(directory, utmp_at(directory))
        assert support.enforced is True
        assert "password-auth" in support.detail

    def test_nested_typed_include_is_followed(self, tmp_path: Path) -> None:
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text("session include postlogin\n", encoding="utf-8")
        (directory / "postlogin").write_text("session include system-auth\n", encoding="utf-8")
        (directory / "system-auth").write_text("session required pam_limits.so\n", encoding="utf-8")
        assert inspect_pam_limits(directory, utmp_at(directory)).enforced is True

    def test_a_non_session_typed_include_is_not_followed(self, tmp_path: Path) -> None:
        """An ``account include`` cannot add a session rule."""
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text("account include password-auth\n", encoding="utf-8")
        (directory / "password-auth").write_text(
            "session required pam_limits.so\n", encoding="utf-8"
        )
        assert inspect_pam_limits(directory, utmp_at(directory)).enforced is False

    def test_auth_rule_does_not_count(self, tmp_path: Path) -> None:
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text("auth required pam_limits.so\n", encoding="utf-8")
        support = inspect_pam_limits(directory, utmp_at(directory))
        assert support.enforced is False

    def test_dash_session_rule_counts(self, tmp_path: Path) -> None:
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text("-session required pam_limits.so\n", encoding="utf-8")
        assert inspect_pam_limits(directory, utmp_at(directory)).enforced is True

    def test_commented_rule_does_not_count(self, tmp_path: Path) -> None:
        directory = tmp_path / "pam.d"
        directory.mkdir()
        (directory / "sshd").write_text("# session required pam_limits.so\n", encoding="utf-8")
        assert inspect_pam_limits(directory, utmp_at(directory)).enforced is False

    def test_missing_session_records_are_not_enforcement(self, pam_dir: Path) -> None:
        """pam_limits counts through utmp: without it the limit is not applied."""
        missing = pam_dir / "no-such-utmp"
        support = inspect_pam_limits(pam_dir, missing)
        assert support.enforced is False
        assert str(missing) in support.detail
        assert str(missing) in support.remedy

    def test_missing_sshd_is_reported_not_assumed(self, tmp_path: Path) -> None:
        support = inspect_pam_limits(tmp_path, utmp_at(tmp_path))
        assert support.enforced is False
        assert "sshd" in support.detail
        assert support.remedy


class TestManagedBlock:
    def test_missing_file_reads_as_no_limits(self, limits_file: Path, pam_dir: Path) -> None:
        assert store(limits_file, pam_dir).managed() == {}
        assert not limits_file.exists()

    def test_set_writes_a_marked_block_and_preserves_other_lines(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limits_file.parent.mkdir(parents=True)
        limits_file.write_text("# site policy\n* soft nofile 4096\n", encoding="utf-8")
        store(limits_file, pam_dir).set("alice", 2)

        text = limits_file.read_text(encoding="utf-8")
        assert "# site policy" in text
        assert "* soft nofile 4096" in text
        assert BLOCK_BEGIN in text
        assert "alice hard maxlogins 2" in text
        assert BLOCK_END in text
        assert stat.S_IMODE(limits_file.stat().st_mode) == 0o644

    def test_two_users_are_written_in_a_stable_order(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limit_store = store(limits_file, pam_dir)
        limit_store.set("bob", 3)
        limit_store.set("alice", 1)
        assert limit_store.managed() == {"alice": 1, "bob": 3}
        text = limits_file.read_text(encoding="utf-8")
        assert text.index("alice hard maxlogins 1") < text.index("bob hard maxlogins 3")

    def test_setting_the_same_limit_does_not_rewrite(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limit_store = store(limits_file, pam_dir)
        limit_store.set("alice", 2)
        before = limits_file.stat().st_mtime_ns
        limit_store.set("alice", 2)
        assert limits_file.stat().st_mtime_ns == before

    def test_remove_deletes_the_entry_and_then_the_empty_block(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limit_store = store(limits_file, pam_dir)
        limit_store.set("alice", 2)
        limit_store.remove("alice")
        text = limits_file.read_text(encoding="utf-8")
        assert BLOCK_BEGIN not in text
        assert "alice" not in text
        assert limit_store.get("alice") is None

    def test_removing_an_unknown_user_does_not_create_a_file(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        store(limits_file, pam_dir).remove("alice")
        assert not limits_file.exists()

    def test_dry_run_records_the_plan_without_touching_the_file(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limit_store = store(limits_file, pam_dir, dry_run=True)
        limit_store.set("alice", 2)
        assert not limits_file.exists()
        assert any(
            "alice" in change and "maxlogins 2" in change for change in limit_store.planned_changes
        )
        limit_store.reset_planned()
        assert limit_store.planned_changes == ()

    def test_malformed_block_is_refused_without_writing(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limits_file.parent.mkdir(parents=True)
        original = f"{BLOCK_BEGIN}\nthis is not a limit\n{BLOCK_END}\n"
        limits_file.write_text(original, encoding="utf-8")
        with pytest.raises(LimitError, match="unrecognised line"):
            store(limits_file, pam_dir).set("alice", 2)
        assert limits_file.read_text(encoding="utf-8") == original

    def test_unterminated_block_is_refused(self, limits_file: Path, pam_dir: Path) -> None:
        limits_file.parent.mkdir(parents=True)
        limits_file.write_text(f"{BLOCK_BEGIN}\nalice hard maxlogins 2\n", encoding="utf-8")
        with pytest.raises(LimitError, match="malformed or duplicated"):
            store(limits_file, pam_dir).set("bob", 2)

    def test_an_external_rule_for_the_same_user_is_refused(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limits_file.parent.mkdir(parents=True)
        limits_file.write_text("alice hard maxlogins 9\n", encoding="utf-8")
        with pytest.raises(LimitError, match="outside the DEIZZEN block"):
            store(limits_file, pam_dir).set("alice", 2)

    def test_an_external_rule_for_another_user_is_preserved(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limits_file.parent.mkdir(parents=True)
        limits_file.write_text("bob hard maxlogins 9\n", encoding="utf-8")
        limit_store = store(limits_file, pam_dir)
        limit_store.set("alice", 2)
        assert "bob hard maxlogins 9" in limits_file.read_text(encoding="utf-8")

    def test_non_utf8_content_is_refused(self, limits_file: Path, pam_dir: Path) -> None:
        limits_file.parent.mkdir(parents=True)
        limits_file.write_bytes(b"\xff\xfe")
        with pytest.raises(LimitError, match="cannot read"):
            store(limits_file, pam_dir).managed()

    def test_username_is_validated(self, limits_file: Path, pam_dir: Path) -> None:
        with pytest.raises(ValidationError):
            store(limits_file, pam_dir).set("1Alice", 2)

    def test_a_mixed_case_username_is_written_verbatim(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limit_store = store(limits_file, pam_dir)
        limit_store.set("HomeUser", 2)
        assert "HomeUser hard maxlogins 2" in limits_file.read_text(encoding="utf-8")

    def test_zero_and_oversized_limits_are_rejected(self, limits_file: Path, pam_dir: Path) -> None:
        limit_store = store(limits_file, pam_dir)
        with pytest.raises(LimitError):
            limit_store.set("alice", 0)
        with pytest.raises(LimitError):
            limit_store.set("alice", 1001)

    def test_an_invalid_username_inside_the_block_is_refused(
        self, limits_file: Path, pam_dir: Path
    ) -> None:
        limits_file.parent.mkdir(parents=True)
        limits_file.write_text(
            f"{BLOCK_BEGIN}\n1Alice hard maxlogins 2\n{BLOCK_END}\n", encoding="utf-8"
        )
        with pytest.raises(LimitError, match="invalid username"):
            store(limits_file, pam_dir).managed()
