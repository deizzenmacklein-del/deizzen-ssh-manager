"""Error taxonomy for DEIZZEN.

All errors raised by application code derive from :class:`DeizzenError` so the
CLI can present a single, consistent failure message and a non-zero exit code
instead of leaking Python tracebacks.
"""

from __future__ import annotations


class DeizzenError(Exception):
    """Base class for every expected DEIZZEN failure."""


class ConfigError(DeizzenError):
    """Configuration is missing, unreadable or invalid."""


class ValidationError(DeizzenError):
    """Operator supplied input failed validation."""


class PrivilegeError(DeizzenError):
    """The operation needs privileges the current process does not have."""


class AccountExistsError(DeizzenError):
    """An account with the requested identity already exists."""


class AccountNotFoundError(DeizzenError):
    """The requested account is unknown to DEIZZEN."""


class InvalidTransitionError(DeizzenError):
    """The requested status change is not allowed from the current status."""


class BackendError(DeizzenError):
    """A privileged host command failed or could not be executed."""


class VerificationError(BackendError):
    """A change was applied but the host does not show the expected result."""


class LimitError(BackendError):
    """A per-user login limit could not be read, applied or verified."""


class LimitEnforcementError(LimitError):
    """The host has no active PAM maxlogins path, so a limit would be cosmetic."""
