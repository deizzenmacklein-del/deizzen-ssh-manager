"""DEIZZEN VPS management system.

Phase 7 of the project: the application foundation, real SSH account management,
PAM-enforced simultaneous login limits, measured per-account bandwidth with
quota enforcement, SSH vs SSH-WebSocket transport accounting, Trojan, VLESS and
VMess accounts managed in a real Xray engine, automatic systemd-timer sampling,
a scheduled health run, verified backups, local administrator roles and an
installer for Ubuntu 22.04/24.04. See ``docs/PHASED_PLAN.md`` for what is
implemented and what is not.
"""

from __future__ import annotations

__version__ = "0.7.0"

__all__ = ["__version__"]
