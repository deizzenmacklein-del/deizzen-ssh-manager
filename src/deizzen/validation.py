"""Input validation and value parsing.

Everything the operator types passes through here before it reaches the database
or a privileged command. The rules are deliberately strict: DEIZZEN creates real
Linux accounts, so a rejected username is always cheaper than a broken one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, timedelta

from .errors import ValidationError

# useradd(8) accepts up to 32 characters. Linux usernames are case-sensitive and
# a leading uppercase letter is valid, so DEIZZEN accepts and preserves the exact
# name the administrator enters. Lowercasing it silently would create a different
# account from the one requested.
USERNAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")

#: Accounts that must never be handed to a DEIZZEN customer. These are compared
#: case-insensitively because a Linux host may already own ``Root`` or ``Admin``.
RESERVED_USERNAMES = frozenset(
    {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "backup",
        "list",
        "irc",
        "gnats",
        "nobody",
        "www-data",
        "systemd-network",
        "systemd-resolve",
        "messagebus",
        "syslog",
        "sshd",
        "_apt",
        "admin",
        "administrator",
        "postgres",
        "mysql",
        "deizzen-xray",
    }
)

#: DEIZZEN's own lower-case names are reserved, but the mixed-case spellings are
#: valid accounts: Linux treats ``Deizzen`` and ``deizzen`` as different users.
APPLICATION_USERNAMES = frozenset({"deizzen", "orbit"})

#: Characters that would corrupt the ``user:password`` record fed to chpasswd.
FORBIDDEN_PASSWORD_CHARS = (":", "\r", "\n", "\x00")

DOMAIN_LABEL_PATTERN = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

#: Weak-password threshold used for a warning, not for rejection. DEIZZEN does
#: not impose a password policy: the administrator chooses the password, and the
#: only hard rules are the ones chpasswd cannot represent safely.
WEAK_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

#: Upper bound for a stored simultaneous-login limit. A larger number is
#: indistinguishable from "unlimited" and is more likely to be a typo.
MAX_CONNECTIONS = 1000

_SIZE_SUFFIXES = {
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1024**4,
    "tib": 1024**4,
}

UNLIMITED_WORDS = frozenset({"", "unlimited", "none", "no"})


def validate_username(username: str) -> str:
    """Return the normalised username or raise :class:`ValidationError`."""
    name = (username or "").strip()
    if not name:
        raise ValidationError("username is required")
    if not USERNAME_PATTERN.match(name):
        raise ValidationError(
            "username must start with a letter or underscore, contain only "
            "A-Z, a-z, 0-9, '-' or '_' and be at most 32 characters"
        )
    if name.lower() in RESERVED_USERNAMES or name in APPLICATION_USERNAMES:
        raise ValidationError(f"username {name!r} is reserved by the operating system")
    return name


def validate_password(password: str, username: str = "") -> str:
    """Check the technical constraints of a password before it reaches chpasswd.

    DEIZZEN deliberately does not enforce a complexity policy: the
    administrator picks the password. The only rejections are values that cannot
    be represented safely in the ``user:password`` record passed to chpasswd on
    stdin. Weak passwords are reported as a warning on the receipt instead.
    """
    if not password:
        raise ValidationError("password is required")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValidationError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    for char in FORBIDDEN_PASSWORD_CHARS:
        if char in password:
            raise ValidationError("password must not contain ':', carriage return or newline")
    return password


def password_warnings(password: str, username: str = "") -> tuple[str, ...]:
    """Advisory warnings about a password that was accepted.

    These never block an operation. They exist so the administrator sees the
    consequence of a weak choice on the account receipt.
    """
    warnings: list[str] = []
    if len(password) < WEAK_PASSWORD_LENGTH:
        warnings.append(
            f"shorter than {WEAK_PASSWORD_LENGTH} characters; DEIZZEN does not enforce "
            "a password policy, so this is only a recommendation"
        )
    if len(set(password)) < 4:
        warnings.append("uses very few different characters")
    if username and password.lower() == username.lower():
        warnings.append("is the same as the username")
    if password != password.strip():
        warnings.append("starts or ends with whitespace, which clients may strip")
    if "@" in password:
        warnings.append(
            "contains '@', which can make the one-line host:port@user:password field ambiguous"
        )
    return tuple(warnings)


def validate_domain(domain: str) -> str:
    """Validate a fully qualified domain name used for connection receipts."""
    name = (domain or "").strip().lower().rstrip(".")
    if not name:
        raise ValidationError("domain is required")
    if len(name) > 253:
        raise ValidationError("domain is longer than 253 characters")
    labels = name.split(".")
    if len(labels) < 2:
        raise ValidationError("domain must contain at least one dot, such as host.tld")
    for label in labels:
        if not DOMAIN_LABEL_PATTERN.match(label):
            raise ValidationError(f"invalid domain label {label!r}")
    top_level = labels[-1]
    if not (top_level.isalpha() or top_level.startswith("xn--")) or len(top_level) < 2:
        raise ValidationError(f"invalid top level domain {top_level!r}")
    return name


def parse_expiry(value: str, today: date | None = None) -> date | None:
    """Parse an expiry specification into a date.

    Accepted forms: an ISO date (``2026-01-31``), a number of days
    (``30`` / ``30d``), weeks (``4w``) or months (``6m``, 30 days each), and the
    literal ``never`` / empty value for an account without expiry.
    """
    text = (value or "").strip().lower()
    if text in {"", "never", "none", "unlimited"}:
        return None
    reference = today or date.today()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        try:
            return date.fromisoformat(text)
        except ValueError as exc:
            raise ValidationError(f"{value!r} is not a valid calendar date") from exc
    match = re.fullmatch(r"(\d+)\s*([dwm]?)", text)
    if not match:
        raise ValidationError(
            "expiry must be an ISO date (YYYY-MM-DD) or a period such as 30d, 4w or 6m"
        )
    amount = int(match.group(1))
    if amount <= 0:
        raise ValidationError("expiry period must be greater than zero")
    unit = match.group(2) or "d"
    days = {"d": 1, "w": 7, "m": 30}[unit]
    return reference + timedelta(days=amount * days)


def parse_quota(value: str) -> int | None:
    """Parse a bandwidth quota; ``None`` means unlimited.

    Zero is rejected on purpose: it cannot mean both "unlimited" and "no
    allowance", so the unlimited case must be written explicitly.
    """
    text = (value or "").strip().lower().replace(" ", "")
    if text in UNLIMITED_WORDS:
        return None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([a-z]+)?", text)
    if not match:
        raise ValidationError("quota must be a number with an optional unit, e.g. 50G")
    amount = float(match.group(1))
    suffix = match.group(2) or "b"
    if suffix not in _SIZE_SUFFIXES:
        raise ValidationError(f"unknown quota unit {suffix!r}; use B, K, M, G or T")
    total = int(amount * _SIZE_SUFFIXES[suffix])
    if total <= 0:
        raise ValidationError(
            "quota must be greater than zero; write 'unlimited' for an account without a quota"
        )
    return total


def parse_quota_input(value: str) -> int | None:
    """A quota as an administrator types it into a form.

    The account form says ``0`` means unlimited, so that spelling is accepted at
    this boundary. :func:`parse_quota` stays strict for everything else, so a
    value that means "no allowance at all" can never reach the database.
    """
    text = (value or "").strip().lower().replace(" ", "")
    if text in {"0", "0b", "0k", "0m", "0g", "0t"}:
        return None
    return parse_quota(value)


def parse_connections(value: str | int | None) -> int | None:
    """Parse a simultaneous-login limit; ``None`` means unlimited.

    ``0``, an empty value and the word ``unlimited`` all mean unlimited, because
    the account form tells the administrator that ``0`` removes the limit.
    """
    if value is None:
        return None
    if isinstance(value, int):
        number = value
        if number == 0:
            return None
        if 1 <= number <= MAX_CONNECTIONS:
            return number
        raise ValidationError(
            f"connection limit must be between 1 and {MAX_CONNECTIONS}, or 0 for unlimited"
        )
    text = (value or "").strip().lower()
    if text in {"", "0", "unlimited", "none", "no"}:
        return None
    if not text.isdigit():
        raise ValidationError(
            "connection limit must be a whole number between 1 and "
            f"{MAX_CONNECTIONS}, or 0 for unlimited"
        )
    number = int(text)
    if number < 1 or number > MAX_CONNECTIONS:
        raise ValidationError(
            f"connection limit must be between 1 and {MAX_CONNECTIONS}, or 0 for unlimited"
        )
    return number


def format_connections(value: int | None) -> str:
    """Render a stored connection limit for tables and receipts."""
    return "unlimited" if value is None else f"{value} simultaneous"


def format_bytes(value: int | None) -> str:
    """Render a byte count using explicit binary units."""
    if value is None:
        return "unlimited"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"


@dataclass(frozen=True)
class AccountRequest:
    """Validated input for creating one SSH account."""

    username: str
    password: str
    expires_on: date | None
    quota_bytes: int | None
    notes: str = ""
    max_connections: int | None = None

    @classmethod
    def build(
        cls,
        username: str,
        password: str,
        expiry: str,
        quota: str = "unlimited",
        notes: str = "",
        today: date | None = None,
        max_connections: str | int | None = None,
    ) -> AccountRequest:
        name = validate_username(username)
        validate_password(password, name)
        reference = today or date.today()
        expires_on = parse_expiry(expiry, reference)
        if expires_on is not None and expires_on <= reference:
            raise ValidationError("expiry date must be in the future")
        return cls(
            username=name,
            password=password,
            expires_on=expires_on,
            quota_bytes=parse_quota_input(quota),
            notes=notes.strip(),
            max_connections=parse_connections(max_connections),
        )
