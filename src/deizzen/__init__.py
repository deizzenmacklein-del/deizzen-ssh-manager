"""DEIZZEN VPS management system.

Phase 8 of the project: the application foundation, real SSH account management,
PAM-enforced simultaneous login limits, measured per-account bandwidth with
quota enforcement, SSH vs SSH-WebSocket transport accounting, Trojan, VLESS and
VMess accounts managed in a real Xray engine, automatic systemd-timer sampling,
a scheduled health run, verified backups, local administrator roles, an
installer for Ubuntu 22.04/24.04, a restricted SSH-WebSocket relay, a managed
Nginx/TLS front end and the SSH welcome banner. See ``docs/PHASED_PLAN.md`` for what is
implemented and what is not.
"""

from __future__ import annotations

__version__ = "0.8.0"

__all__ = ["__version__"]
