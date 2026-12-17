"""DEIZZEN VPS management system.

Phase 5 of the project: the application foundation, real SSH account management,
PAM-enforced simultaneous login limits, measured per-account bandwidth with
quota enforcement, SSH vs SSH-WebSocket transport accounting, and Trojan, VLESS
and VMess accounts managed in a real Xray engine with targeted session
termination. See ``docs/PHASED_PLAN.md`` for what is implemented and what is not.
"""

from __future__ import annotations

__version__ = "0.5.0"

__all__ = ["__version__"]
