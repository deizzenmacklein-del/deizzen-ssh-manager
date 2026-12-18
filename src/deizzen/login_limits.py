"""Per-user simultaneous login limits through Linux PAM.

OpenSSH has no per-user connection limit of its own: ``MaxSessions`` limits the
channels of one TCP connection and ``MaxStartups`` is global. Linux PAM's
``pam_limits`` module does enforce ``maxlogins`` per user when a session is
opened. Ubuntu's ``openssh-server`` package ships the required
``session required pam_limits.so`` line in ``/etc/pam.d/sshd``; the Red Hat
family reaches the same module through ``session include password-auth``.
DEIZZEN therefore owns one small, marked block in ``/etc/security/limits.d``:

    # BEGIN DEIZZEN MANAGED LOGIN LIMITS
    alice hard maxlogins 2
    # END DEIZZEN MANAGED LOGIN LIMITS

Everything outside that block is preserved byte for byte (apart from line-ending
normalisation). DEIZZEN refuses to touch a file whose managed block is
malformed, and it will not overwrite a ``maxlogins`` rule an administrator wrote
somewhere else.

The limit is enforced when a new login session starts. It does not disconnect a
session that is already open when the limit is lowered, and it counts login
sessions, not devices. Both facts are documented in the receipts and in
``docs/ARCHITECTURE.md``.

``pam_limits`` counts sessions through ``utmp``, and OpenSSH only records a
session there when it allocates a terminal. A host without ``/run/utmp``
therefore enforces nothing, so the check below treats a missing utmp file as
"cannot enforce" rather than claiming protection that does not exist.
"""

from __future__ import annotations

import fcntl
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .errors import LimitError, ValidationError
from .logsetup import get_logger
from .paths import DEFAULT_UTMP_FILE
from .validation import MAX_CONNECTIONS, validate_username

log = get_logger("login_limits")

BLOCK_BEGIN = "# BEGIN DEIZZEN MANAGED LOGIN LIMITS"
BLOCK_END = "# END DEIZZEN MANAGED LOGIN LIMITS"
LIMIT_ITEM = "maxlogins"

#: Directives that pull another file into a PAM stack. ``@include`` is the
#: Debian spelling, ``include``/``substack`` the Red Hat one.
INCLUDE_DIRECTIVES = frozenset({"include", "@include", "substack", "@substack"})
#: Line types that open a login session; a leading ``-`` means "ignore failure".
SESSION_TYPES = frozenset({"session", "-session"})


@dataclass(frozen=True)
class LimitSupport:
    """Whether PAM will actually enforce a maxlogins entry for SSH logins."""

    enforced: bool
    detail: str
    #: What the administrator can do about it; empty when nothing is wrong.
    remedy: str = ""


def inspect_pam_limits(pam_dir: Path, utmp_file: Path = DEFAULT_UTMP_FILE) -> LimitSupport:
    """Check whether ``pam_limits.so`` is part of the sshd PAM session stack.

    Only a session rule counts: an ``auth`` rule would not limit anything. Two
    include styles have to be followed, because the distributions DEIZZEN
    supports use different ones:

    * ``@include common-session`` (Ubuntu/Debian) pulls a whole file in; the
      included lines keep their own types.
    * ``session include password-auth`` (Red Hat family) pulls a file into one
      stack only, so it can add a session rule only when the line itself is a
      session line.
    """
    sshd = pam_dir / "sshd"
    if not sshd.is_file():
        return LimitSupport(
            enforced=False,
            detail=(
                f"{sshd} was not found, so DEIZZEN cannot confirm that SSH logins apply pam_limits"
            ),
            remedy="Install the OpenSSH server so the sshd PAM configuration exists",
        )

    seen: set[Path] = set()
    pending = [sshd]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            text = current.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return LimitSupport(enforced=False, detail=f"cannot read {current}: {exc}")
        for raw in text.splitlines():
            tokens = raw.split("#", 1)[0].split()
            if not tokens:
                continue
            if tokens[0] in INCLUDE_DIRECTIVES and len(tokens) >= 2:
                # Type-less include: the file's lines apply with their own types.
                pending.extend(_included(pam_dir, tokens[1], seen))
                continue
            is_session = tokens[0] in SESSION_TYPES
            if len(tokens) >= 3 and tokens[1] in INCLUDE_DIRECTIVES:
                if is_session:
                    pending.extend(_included(pam_dir, tokens[2], seen))
                continue
            # Only a session rule limits a login. ``auth`` or ``account`` rules
            # for the same module would not.
            if not is_session:
                continue
            if any(Path(token).name == "pam_limits.so" for token in tokens):
                detail = f"pam_limits.so is in the sshd PAM chain ({current})"
                if utmp_file.is_file():
                    return LimitSupport(enforced=True, detail=detail)
                return LimitSupport(
                    enforced=False,
                    detail=(
                        f"{detail} but {utmp_file} does not exist, so pam_limits has no "
                        "session to count and the limit would not be enforced"
                    ),
                    remedy=(
                        f"Create {utmp_file} (systemd does this at boot from the "
                        "F! /run/utmp rule in tmpfiles.d/systemd.conf)"
                    ),
                )
    return LimitSupport(
        enforced=False,
        detail=f"pam_limits.so is not in the sshd PAM session stack under {pam_dir}",
        remedy=(
            "Add 'session required pam_limits.so' to /etc/pam.d/sshd after backing it up, "
            "then re-check with 'deizzen limits'"
        ),
    )


def _included(pam_dir: Path, name: str, seen: set[Path]) -> list[Path]:
    """Resolve one include target, refusing to escape the PAM directory."""
    included = pam_dir / name
    if included.is_file() and included not in seen:
        return [included]
    return []


class LoginLimitStore:
    """Reads and writes the DEIZZEN-managed block of login limits."""

    def __init__(
        self,
        path: Path,
        pam_dir: Path,
        dry_run: bool = False,
        utmp_file: Path = DEFAULT_UTMP_FILE,
    ) -> None:
        if path.suffix != ".conf":
            raise LimitError(f"{path} is not a .conf file; refusing to manage it")
        self.path = path
        self.pam_dir = pam_dir
        self.dry_run = dry_run
        self.utmp_file = utmp_file
        self._planned: list[str] = []

    # -- reads ------------------------------------------------------------- #

    @property
    def planned_changes(self) -> tuple[str, ...]:
        return tuple(self._planned)

    def reset_planned(self) -> None:
        """Forget plans of a previous operation before a new one starts."""
        self._planned.clear()

    def support(self) -> LimitSupport:
        return inspect_pam_limits(self.pam_dir, self.utmp_file)

    def managed(self) -> dict[str, int]:
        """Return the limits DEIZZEN owns, keyed by username."""
        _, limits = self._read_parts()
        return limits

    def get(self, username: str) -> int | None:
        return self.managed().get(username)

    # -- writes ------------------------------------------------------------ #

    def set(self, username: str, limit: int | None) -> None:
        """Apply or remove one limit. ``None`` removes the entry."""
        name = validate_username(username)
        if limit is not None and not 1 <= limit <= MAX_CONNECTIONS:
            raise LimitError(f"a connection limit must be between 1 and {MAX_CONNECTIONS}")
        outside, limits = self._read_parts()
        if limit is None:
            if name not in limits:
                return
            del limits[name]
        else:
            # Only the user being changed matters here: a rule for somebody
            # else belongs to the administrator and is preserved.
            self._reject_external_conflicts(outside.splitlines(), frozenset({name}))
            if name in limits and limits[name] == limit:
                return
            limits[name] = limit

        content = self._compose(outside, limits)
        description = (
            f"remove {name} from {self.path}"
            if limit is None
            else f"write {name} {LIMIT_ITEM} {limit} to {self.path}"
        )
        if self.dry_run:
            self._planned.append(description)
            log.info("dry-run: %s", description)
            return
        self._write(content)
        stored = self.get(name)
        if stored != limit:
            raise LimitError(
                f"the login limit file {self.path} does not contain the expected "
                f"limit for {name!r} after writing"
            )
        log.info("%s", description)

    def remove(self, username: str) -> None:
        self.set(username, None)

    # -- internals --------------------------------------------------------- #

    def _read_parts(self) -> tuple[str, dict[str, int]]:
        try:
            content = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return "", {}
        except (OSError, UnicodeDecodeError) as exc:
            # Refuse rather than decode with replacement: rewriting the file
            # would silently change bytes DEIZZEN does not own.
            raise LimitError(f"cannot read {self.path}: {exc}") from exc

        lines = content.splitlines()
        starts = [index for index, line in enumerate(lines) if line.strip() == BLOCK_BEGIN]
        ends = [index for index, line in enumerate(lines) if line.strip() == BLOCK_END]
        if not starts and not ends:
            return content.rstrip("\n"), {}
        if len(starts) != 1 or len(ends) != 1 or starts[0] > ends[0]:
            raise LimitError(
                f"{self.path} contains a malformed or duplicated DEIZZEN login-limit "
                "block; fix it by hand before DEIZZEN can manage limits again"
            )

        limits: dict[str, int] = {}
        for raw in lines[starts[0] + 1 : ends[0]]:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            tokens = line.split()
            if len(tokens) != 4 or tokens[1] != "hard" or tokens[2] != LIMIT_ITEM:
                raise LimitError(
                    f"unrecognised line in the DEIZZEN login-limit block: {raw!r}; "
                    "fix it by hand before DEIZZEN can manage limits again"
                )
            if not tokens[3].isdigit() or not 1 <= int(tokens[3]) <= MAX_CONNECTIONS:
                raise LimitError(f"invalid login limit {tokens[3]!r} in {self.path}")
            try:
                limits[validate_username(tokens[0])] = int(tokens[3])
            except ValidationError as exc:
                raise LimitError(
                    f"invalid username {tokens[0]!r} in the DEIZZEN login-limit "
                    f"block of {self.path}: {exc}"
                ) from exc

        outside_lines = lines[: starts[0]] + lines[ends[0] + 1 :]
        outside = "\n".join(outside_lines).rstrip("\n")
        return outside, limits

    def _reject_external_conflicts(self, lines: list[str], candidates: frozenset[str]) -> None:
        """Refuse to manage a user whose maxlogins is already set elsewhere.

        Without this check DEIZZEN would silently create a second rule, and the
        effective value would depend on the order pam_limits reads the files.
        """
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            tokens = line.split()
            if (
                len(tokens) == 4
                and tokens[2] == LIMIT_ITEM
                and tokens[1] in {"hard", "-"}
                and tokens[0] in candidates
            ):
                raise LimitError(
                    f"{self.path} already configures {LIMIT_ITEM} for {tokens[0]!r} "
                    f"outside the DEIZZEN block: {raw!r}; remove that line first"
                )

    def _compose(self, outside: str, limits: dict[str, int]) -> str:
        prefix = outside.rstrip("\n")
        if not limits:
            return f"{prefix}\n" if prefix else ""
        block = [BLOCK_BEGIN]
        block.extend(f"{name} hard {LIMIT_ITEM} {limits[name]}" for name in sorted(limits))
        block.append(BLOCK_END)
        body = "\n".join(block)
        return f"{prefix}\n\n{body}\n" if prefix else f"{body}\n"

    def _write(self, content: str) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        except OSError as exc:
            raise LimitError(f"cannot create {self.path.parent}: {exc}") from exc
        with self._lock():
            temporary: str | None = None
            try:
                descriptor, temporary = tempfile.mkstemp(
                    dir=str(self.path.parent), prefix=".deizzen-limits-", suffix=".tmp"
                )
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temporary, 0o644)
                os.replace(temporary, self.path)
            except OSError as exc:
                if temporary is not None:
                    Path(temporary).unlink(missing_ok=True)
                raise LimitError(f"cannot write {self.path}: {exc}") from exc

    @contextmanager
    def _lock(self) -> Iterator[None]:
        """Serialise read-modify-write cycles between DEIZZEN processes."""
        lock_path = self.path.with_name(self.path.name + ".lock")
        try:
            handle = lock_path.open("a+", encoding="utf-8")
        except OSError as exc:
            raise LimitError(f"cannot create {lock_path}: {exc}") from exc
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()
