"""Read-write IMAP action primitives for icloud-helper.

This module owns all read-write IMAP access.  It is the only place in
the package that opens a read-write IMAP session.  flagged.py retains
its read-only contract and is never imported here for write purposes.

Actions:
- move_message: RFC 6851 MOVE (COPY+FLAG fallback, no EXPUNGE).
- trash_message: Move to the configured trash folder (MOVE only; same
  no-EXPUNGE guarantee).

All callers must validate the folder allowlist and uidvalidity BEFORE
calling into this module.  This module trusts its inputs.

Compatible with Python 3.9 (.venv) and Python 3.13 (.venv-mcp).
"""

from __future__ import annotations

import imaplib
import logging
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List, NamedTuple, Optional, Set, Tuple

from icloud_helper.disposition import (
    _encode_mailbox,
    _LIST_FLAGS_RE,
    _LIST_MBOX_RE,
    DispositionResult,
    move_to_folder,
    resolve_special_use_mailbox,
    _SPECIAL_USE_ARCHIVE,
    _SPECIAL_USE_TRASH,
)
from icloud_helper.flagged import get_uidvalidity
from icloud_helper.imap_client import (
    connect_and_login,
    select_folder_readwrite,
    uid_search,
)
from icloud_helper.secrets import read_secret

log = logging.getLogger(__name__)

_IMAP_HOST = "imap.mail.me.com"
_IMAP_PORT = 993


class ActionsError(Exception):
    """Raised when open_readwrite_session encounters a fatal error.

    Mirrors FlaggedError in flagged.py.  Callers should catch this rather
    than SystemExit so a credential or IMAP failure does not kill the
    shared MCP server process.
    """


@contextmanager
def open_readwrite_session(
    folder: str,
    secrets_base: Path,
) -> Iterator[Tuple[imaplib.IMAP4_SSL, int]]:
    """Open a read-write IMAP session and yield (imap, uidvalidity).

    Credentials are read from ``secrets_base/icloud_email`` and
    ``secrets_base/icloud_app_password``.  The folder is selected in
    read-write mode so MOVE and STORE commands are available.

    The connection is always logged out on exit, even if the body raises.

    Any ``SystemExit`` raised by ``read_secret``, ``connect_and_login``, or
    ``select_folder_readwrite`` is converted to ``ActionsError`` so that
    transient credential/IMAP failures do not kill the shared stdio MCP
    server process.

    Args:
        folder: IMAP mailbox folder to select (read-write).
        secrets_base: Directory containing ``icloud_email`` and
            ``icloud_app_password`` secrets files.

    Yields:
        Tuple of (authenticated IMAP4_SSL connection, UIDVALIDITY integer).

    Raises:
        ActionsError: On credential read failure, connection failure,
            login failure, or folder-selection failure.
    """
    try:
        username = read_secret(secrets_base / "icloud_email")
        password = read_secret(secrets_base / "icloud_app_password")
    except SystemExit as exc:
        raise ActionsError("could not read IMAP credentials") from exc

    try:
        imap = connect_and_login(_IMAP_HOST, _IMAP_PORT, username, password)
    except SystemExit as exc:
        raise ActionsError("imap connect/login failed") from exc

    try:
        try:
            select_folder_readwrite(imap, folder)
        except SystemExit as exc:
            raise ActionsError("folder selection failed") from exc
        uidvalidity = get_uidvalidity(imap)
        yield imap, uidvalidity
    finally:
        try:
            imap.logout()
        except Exception:  # pylint: disable=broad-except
            pass


def move_message(
    imap: imaplib.IMAP4_SSL,
    uid: int,
    dest_folder: str,
    source_folder: str,
) -> DispositionResult:
    """Move a single message to ``dest_folder`` via RFC 6851 MOVE.

    Falls back to COPY + STORE \\Deleted if the server does not support
    MOVE.  EXPUNGE is never issued — the fallback leaves a struck-through
    copy in the source folder (reversible via undelete/expunge from the
    client side if needed).

    Attempts special-use resolution for archive destinations: if the server
    advertises a ``\\Archive`` mailbox via LIST (SPECIAL-USE), it takes
    precedence over the caller-supplied name.

    Args:
        imap: Authenticated IMAP4_SSL connection with ``source_folder``
            selected in read-write mode.
        uid: Message UID to move.
        dest_folder: Destination IMAP folder name (plain, unquoted).
        source_folder: Source folder name for result metadata and logs.

    Returns:
        DispositionResult with action ``"move_to_unsubscribed"`` on
        success (re-uses the existing action label from disposition.py).
    """
    resolved = resolve_special_use_mailbox(
        imap, _SPECIAL_USE_ARCHIVE, dest_folder
    )
    # dry_run=False because callers have already checked the confirmed gate.
    return move_to_folder(
        imap,
        uid,
        resolved,
        dry_run=False,
        source_folder=source_folder,
    )


def trash_message(
    imap: imaplib.IMAP4_SSL,
    uid: int,
    trash_folder: str,
    source_folder: str,
) -> DispositionResult:
    """Move a single message to the trash folder.

    Uses the same RFC 6851 MOVE + COPY+FLAG fallback path as
    move_message.  EXPUNGE is never issued.

    Attempts special-use resolution: if the server advertises a ``\\Trash``
    mailbox via LIST (SPECIAL-USE), that name is used instead of the
    caller-supplied ``trash_folder``.  Falls back to ``trash_folder``
    (now correctly quoted via ``_encode_mailbox``) when resolution fails.

    Args:
        imap: Authenticated IMAP4_SSL connection with ``source_folder``
            selected in read-write mode.
        uid: Message UID to trash.
        trash_folder: Destination trash folder name (plain, unquoted,
            from config).
        source_folder: Source folder name for result metadata.

    Returns:
        DispositionResult with action ``"trash"`` and detail indicating
        the resolved trash destination.
    """
    resolved = resolve_special_use_mailbox(
        imap, _SPECIAL_USE_TRASH, trash_folder
    )
    result = move_to_folder(
        imap,
        uid,
        resolved,
        dry_run=False,
        source_folder=source_folder,
    )
    # Relabel the action so callers can distinguish trash from generic move.
    return DispositionResult(
        folder=result.folder,
        uid=result.uid,
        action="trash",
        success=result.success,
        detail=result.detail,
    )


def normalise_mailbox(raw: str) -> str:
    """Casefold a raw (modified UTF-7) mailbox name for comparison.

    Drops ``=`` padding inside ``&...-`` runs: disposition._modified_utf7
    emits ``&APY=-`` where servers send ``&APY-``, so the two spellings
    of one name must compare equal.
    """
    return re.sub(
        r"&([^-]*)-", lambda m: "&" + m.group(1).replace("=", "") + "-", raw
    ).casefold()


def trash_or_junk_mailboxes(imap: imaplib.IMAP4_SSL) -> Set[str]:
    """Return casefolded raw LIST names carrying \\Trash or \\Junk.

    Unlike disposition.resolve_special_use_mailbox this fails closed: a LIST
    error means the caller cannot tell, so it must refuse.  Names are the
    server's raw (modified UTF-7) form.

    Raises:
        ActionsError: On IMAP error, socket error or non-OK LIST.
    """
    try:
        status, data = imap.list('""', "*")
    except (imaplib.IMAP4.error, OSError) as exc:
        raise ActionsError(f"special-use LIST failed: {exc}"[:200]) from exc
    if status != "OK":
        raise ActionsError(f"special-use LIST returned {status}")
    names: Set[str] = set()
    for item in data or []:
        if item is None:
            continue
        line = item.decode("ascii", errors="replace") if isinstance(
            item, bytes) else str(item)
        flags = _LIST_FLAGS_RE.search(line)
        mbox = _LIST_MBOX_RE.search(line)
        if not flags or not mbox:
            continue
        lowered = flags.group(1).lower()
        if "\\trash" in lowered or "\\junk" in lowered:
            names.add(normalise_mailbox(mbox.group(1) or mbox.group(2)))
    return names


class MoveOutcomeUnknown(ActionsError):
    """The connection died mid-MOVE, so what moved cannot be known."""


class MoveOutcome(NamedTuple):
    """Result of move_uids_strict (all lists sorted).

    Attributes:
        moved: UIDs confirmed gone from the source folder.
        missing: UIDs that were not in the source folder to begin with.
        not_moved: UIDs present before the MOVE and still there after it.
        error: Server text when the MOVE was refused (NO/BAD), else "".
    """

    moved: List[int]
    missing: List[int]
    not_moved: List[int]
    error: str


_COPYUID_RE = re.compile(rb"COPYUID\s+\d+\s+([\d:,]+)\s+[\d:,]+", re.I)


def _uid_ranges(text: bytes) -> List[Tuple[int, int]]:
    """Parse an IMAP UID set such as ``b"5:7,9"`` into (min, max) pairs.

    Ranges may be written in either order (RFC 3501 allows ``7:5``) and are
    never expanded, so ``1:4294967295`` costs nothing.
    """
    out: List[Tuple[int, int]] = []
    for part in text.decode("ascii").split(","):
        lo, _, hi = part.partition(":")
        first, second = int(lo), int(hi or lo)
        out.append((min(first, second), max(first, second)))
    return out


def _copyuid_ranges(
    imap: imaplib.IMAP4_SSL, data: object
) -> Optional[List[Tuple[int, int]]]:
    """Return source UID ranges from a COPYUID response code, or None."""
    chunks: List[bytes] = [d for d in (data or []) if isinstance(d, bytes)]  # type: ignore[union-attr]
    try:
        _typ, extra = imap.response("OK")
        if isinstance(extra, (list, tuple)):
            chunks.extend(d for d in extra if isinstance(d, bytes))
    except (imaplib.IMAP4.error, AttributeError, ValueError):
        pass
    found: List[Tuple[int, int]] = []
    for chunk in chunks:
        match = _COPYUID_RE.search(chunk)
        if match:
            found.extend(_uid_ranges(match.group(1)))
    return found or None


def _strict_remaining(imap: imaplib.IMAP4_SSL, spec: str) -> Set[int]:
    """UID SEARCH that fails loudly; used to verify what a MOVE did.

    Raises:
        MoveOutcomeUnknown: On any IMAP error or non-OK status.
    """
    try:
        status, data = imap.uid("SEARCH", None, f"UID {spec}")  # type: ignore[attr-defined]
    except (imaplib.IMAP4.error, OSError) as exc:
        raise MoveOutcomeUnknown(f"post-MOVE check failed: {exc}"[:200]) from exc
    if status != "OK":
        raise MoveOutcomeUnknown(f"post-MOVE SEARCH returned {status}")
    raw = data[0] if data else None
    if not raw:
        return set()
    if isinstance(raw, bytes):
        raw = raw.decode("ascii", errors="ignore")
    return {int(p) for p in str(raw).split() if p.isdigit()}


def move_uids_strict(
    imap: imaplib.IMAP4_SSL,
    uids: List[int],
    dest: str,
) -> MoveOutcome:
    """Move ``uids`` with one RFC 6851 ``UID MOVE``; no fallback of any kind.

    Issues only ``UID SEARCH`` and one ``UID MOVE``.  Never CREATE, COPY,
    STORE or EXPUNGE.  The caller must have checked the MOVE capability.
    What actually moved is taken from the COPYUID response code when the
    server sends one, otherwise from a second read-only SEARCH.

    Args:
        imap: Connection with the source folder selected read-write.
        uids: Requested UIDs.
        dest: Destination mailbox name (plain, unquoted).

    Returns:
        MoveOutcome(moved, missing, not_moved, error).

    Raises:
        MoveOutcomeUnknown: If the connection aborted during the MOVE.
    """
    wanted = set(uids)
    spec = ",".join(str(u) for u in sorted(wanted))
    present = set(uid_search(imap, f"UID {spec}")) & wanted
    missing = sorted(wanted - present)
    if not present:
        return MoveOutcome([], missing, [], "")
    error = ""
    ranges: Optional[List[Tuple[int, int]]] = None
    try:
        status, data = imap.uid(
            "MOVE",
            ",".join(str(u) for u in sorted(present)),
            _encode_mailbox(dest),
        )
        if status == "OK":
            ranges = _copyuid_ranges(imap, data)
        else:
            error = f"UID MOVE refused: {data!r}"[:200]
    except (imaplib.IMAP4.abort, OSError, ValueError) as exc:
        # abort, TimeoutError, ConnectionResetError, ssl.SSLError, bad COPYUID
        raise MoveOutcomeUnknown(
            f"outcome unknown after MOVE: {type(exc).__name__}: {exc}"[:200]
        ) from exc
    except imaplib.IMAP4.error as exc:
        error = f"UID MOVE failed: {exc}"[:200]
    if ranges is not None:
        moved = {u for u in present if any(lo <= u <= hi for lo, hi in ranges)}
    else:
        moved = present - _strict_remaining(imap, spec)
    return MoveOutcome(
        sorted(moved), missing, sorted(present - moved), error
    )
