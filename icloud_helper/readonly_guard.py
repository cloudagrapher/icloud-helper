"""Process-wide read-only switch for the remote (HTTP) deployment.

The remote entrypoint (``remote_server.py``) registers only read tools, so
no write path is reachable through MCP.  This module is the second layer:
when read-only mode is on, every code path that can change the mailbox or
reach the network on the user's behalf refuses to run, even if a future
change accidentally exposes it.

Guarded paths:
- ``imap_client.select_folder_readwrite`` (IMAP MOVE/STORE need a rw SELECT)
- ``unsubscribe.unsubscribe_one_click`` (HTTPS POST/GET egress)
- ``unsubscribe.unsubscribe_mailto`` (SMTP send via iCloud)

One narrow exemption exists: ``exempt(INBOX_ARCHIVE_MOVE)`` lets
``select_folder_readwrite`` open INBOX read-write, and nothing else.  It is
entered only by ``mcp_server.archive_inbox_messages`` (itself registered
remotely only when ``allow_remote_inbox_archive`` is true).  Other folders,
unsubscribe egress and SMTP stay refused inside the block.

Read-only mode is on when ``enable()`` has been called in this process or
the environment variable ``ICLOUD_HELPER_READ_ONLY`` is ``"1"``.  The local
stdio server never sets either, so its behaviour is unchanged.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator, Optional

ENV_VAR = "ICLOUD_HELPER_READ_ONLY"

_ENABLED = False  # pylint: disable=invalid-name

# Named exemption: INBOX read-write SELECT for the remote INBOX->Archive move.
INBOX_ARCHIVE_MOVE = "inbox_archive_move"

_EXEMPTION: ContextVar[Optional[str]] = ContextVar(
    "icloud_helper_readonly_exemption", default=None
)


class ReadOnlyModeError(RuntimeError):
    """Raised when a write or egress path runs while read-only mode is on."""


def enable() -> None:
    """Turn read-only mode on for the rest of this process."""
    global _ENABLED  # pylint: disable=global-statement
    _ENABLED = True


def disable() -> None:
    """Turn the in-process flag off (tests only; the env var still applies)."""
    global _ENABLED  # pylint: disable=global-statement
    _ENABLED = False


def is_read_only() -> bool:
    """Return True when read-only mode is on.

    Returns:
        True if ``enable()`` was called or ``ICLOUD_HELPER_READ_ONLY=1``.
    """
    return _ENABLED or os.environ.get(ENV_VAR, "") == "1"


@contextmanager
def exempt(name: str) -> Iterator[None]:
    """Grant the named exemption for the duration of the block.

    Args:
        name: Exemption name, e.g. ``INBOX_ARCHIVE_MOVE``.

    Yields:
        None.  The previous exemption is restored on exit, even on error.
    """
    token = _EXEMPTION.set(name)
    try:
        yield
    finally:
        _EXEMPTION.reset(token)


def assert_writes_allowed(
    operation: str, *, exemption: Optional[str] = None
) -> None:
    """Refuse ``operation`` when read-only mode is on.

    Args:
        operation: Short description used in the error message.
        exemption: Exemption name that permits this call when it is the
            one currently active via ``exempt()``.

    Raises:
        ReadOnlyModeError: If read-only mode is on and the named
            exemption is not active.
    """
    if not is_read_only():
        return
    if exemption is not None and _EXEMPTION.get() == exemption:
        return
    raise ReadOnlyModeError(
        f"{operation} refused: icloud-helper is running in read-only mode"
    )
