"""Validation rules: the guard between operator input and a privileged command."""

from __future__ import annotations

from datetime import date

import pytest

from deizzen.errors import ValidationError
from deizzen.validation import (
    AccountRequest,
    format_bytes,
    format_connections,
    parse_connections,
    parse_expiry,
    parse_quota,
    password_warnings,
    validate_domain,
    validate_password,
    validate_username,
)


class TestUsername:
    @pytest.mark.parametrize(
        "name",
        ["alice", "bob_2", "user-01", "_svc", "a", "Home", "Deizzen", "DEIZZEN", "HomeUser"],
    )
    def test_accepts_valid_names(self, name: str) -> None:
        assert validate_username(name) == name

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "1alice",
            "alice!",
            "alice bob",
            "a" * 33,
            "root",
            "Root",
            "www-data",
            "deizzen",
            "orbit",
            "-alice",
        ],
    )
    def test_rejects_invalid_names(self, name: str) -> None:
        with pytest.raises(ValidationError):
            validate_username(name)

    def test_preserves_the_exact_case_the_administrator_entered(self) -> None:
        assert validate_username("Home") == "Home"
        assert validate_username("HomeUser") == "HomeUser"
        assert validate_username("homeuser") == "homeuser"
        assert validate_username("DEIZZEN-USER") == "DEIZZEN-USER"


class TestPassword:
    def test_accepts_a_reasonable_password(self) -> None:
        assert validate_password("correct-horse-battery") == "correct-horse-battery"

    def test_accepts_a_short_administrator_chosen_password(self) -> None:
        # DEIZZEN does not impose a complexity policy; it only reports the risk.
        assert validate_password("short", "alice") == "short"
        assert validate_password("alicealicealice", "alice") == "alicealicealice"
        assert validate_password("aaaaaaaaaaaaaaaa", "alice") == "aaaaaaaaaaaaaaaa"

    @pytest.mark.parametrize(
        "password",
        [
            "",
            "a" * 129,
            "has:colon-in-it",
            "has\nnewline-in-it",
            "has\rcarriage-return",
        ],
    )
    def test_rejects_values_chpasswd_cannot_represent(self, password: str) -> None:
        with pytest.raises(ValidationError):
            validate_password(password, "alice")

    def test_warns_about_weak_but_accepted_passwords(self) -> None:
        assert any("shorter than 8" in warning for warning in password_warnings("short"))
        assert any("few different" in warning for warning in password_warnings("aaaaaaaa"))
        assert any(
            "same as the username" in warning for warning in password_warnings("alice", "alice")
        )
        assert password_warnings("correct-horse-battery", "alice") == ()


class TestDomain:
    @pytest.mark.parametrize(
        "domain", ["panel.example.com", "example.com", "a.b.example.co.uk", "xn--bcher-kva.example"]
    )
    def test_accepts_valid_domains(self, domain: str) -> None:
        assert validate_domain(domain) == domain

    def test_lowercases_and_strips_trailing_dot(self) -> None:
        assert validate_domain("Panel.Example.COM.") == "panel.example.com"

    @pytest.mark.parametrize(
        "domain", ["", "localhost", "example", "-bad.example.com", "bad-.example.com", "a" * 254]
    )
    def test_rejects_invalid_domains(self, domain: str) -> None:
        with pytest.raises(ValidationError):
            validate_domain(domain)


class TestExpiry:
    def test_iso_date(self) -> None:
        assert parse_expiry("2026-06-30", today=date(2026, 1, 1)) == date(2026, 6, 30)

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("30", date(2026, 1, 31)),
            ("30d", date(2026, 1, 31)),
            ("4w", date(2026, 1, 29)),
            ("1m", date(2026, 1, 31)),
        ],
    )
    def test_periods(self, value: str, expected: date) -> None:
        assert parse_expiry(value, today=date(2026, 1, 1)) == expected

    @pytest.mark.parametrize("value", ["", "never", "none"])
    def test_no_expiry(self, value: str) -> None:
        assert parse_expiry(value) is None

    @pytest.mark.parametrize("value", ["0d", "-5", "tomorrow", "2026-13-01", "10y"])
    def test_rejects_nonsense(self, value: str) -> None:
        with pytest.raises(ValidationError):
            parse_expiry(value, today=date(2026, 1, 1))


class TestConnectionLimit:
    def test_unlimited_forms(self) -> None:
        for value in (None, "", "0", 0, "unlimited", "none"):
            assert parse_connections(value) is None

    @pytest.mark.parametrize(("value", "expected"), [("1", 1), (2, 2), ("1000", 1000)])
    def test_positive_limits(self, value: str | int, expected: int) -> None:
        assert parse_connections(value) == expected

    @pytest.mark.parametrize("value", ["-1", "1001", "two", "1.5", 1001])
    def test_rejects_nonsense(self, value: str | int) -> None:
        with pytest.raises(ValidationError):
            parse_connections(value)

    def test_formatting(self) -> None:
        assert format_connections(None) == "unlimited"
        assert format_connections(3) == "3 simultaneous"


class TestQuota:
    def test_unlimited(self) -> None:
        assert parse_quota("unlimited") is None
        assert parse_quota("") is None

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("1024", 1024),
            ("10K", 10 * 1024),
            ("50M", 50 * 1024**2),
            ("100G", 100 * 1024**3),
            ("1.5G", int(1.5 * 1024**3)),
            ("2T", 2 * 1024**4),
        ],
    )
    def test_sizes(self, value: str, expected: int) -> None:
        assert parse_quota(value) == expected

    def test_zero_is_ambiguous_and_rejected(self) -> None:
        with pytest.raises(ValidationError, match="unlimited"):
            parse_quota("0")

    def test_unknown_unit(self) -> None:
        with pytest.raises(ValidationError, match="unit"):
            parse_quota("10 potatoes")


def test_format_bytes() -> None:
    assert format_bytes(None) == "unlimited"
    assert format_bytes(512) == "512 B"
    assert format_bytes(1024) == "1.0 KiB"
    assert format_bytes(1024**3) == "1.0 GiB"


class TestAccountRequest:
    def test_builds_a_valid_request(self) -> None:
        request = AccountRequest.build(
            "alice", "correct-horse-battery", "30d", "50G", " first customer ", date(2026, 1, 1)
        )
        assert request.username == "alice"
        assert request.expires_on == date(2026, 1, 31)
        assert request.quota_bytes == 50 * 1024**3
        assert request.notes == "first customer"
        assert request.max_connections is None

    def test_reads_a_connection_limit(self) -> None:
        request = AccountRequest.build(
            "alice",
            "short",
            "30d",
            "50G",
            "first customer",
            today=date(2026, 1, 1),
            max_connections="3",
        )
        assert request.max_connections == 3
        assert request.expires_on == date(2026, 1, 31)

    def test_rejects_a_past_expiry(self) -> None:
        with pytest.raises(ValidationError, match="future"):
            AccountRequest.build(
                "alice", "correct-horse-battery", "2025-01-01", today=date(2026, 1, 1)
            )
