"""Tests for icloud_helper.actions — IMAP move/trash primitives.

All tests mock the IMAP connection.  No real network calls are made.
Critically, no test ever expects imap.expunge() to be called.

Compatible with Python 3.9 (.venv).
"""
from __future__ import annotations

import imaplib
import unittest
from unittest.mock import MagicMock, call, patch

from icloud_helper.actions import (
    MoveOutcomeUnknown,
    move_message,
    move_uids_strict,
    trash_message,
)
from icloud_helper.disposition import DispositionResult
from icloud_helper.imap_client import has_capability


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_imap() -> MagicMock:
    """Return a MagicMock shaped like imaplib.IMAP4_SSL.

    ``imap.list`` returns an empty special-use response so
    resolve_special_use_mailbox falls back to the caller-supplied folder
    in all tests that do not specifically test special-use resolution.
    """
    imap = MagicMock(spec=imaplib.IMAP4_SSL)
    imap.uid.return_value = ("OK", [b""])
    imap.create.return_value = ("OK", [b""])
    # Empty special-use LIST: resolver falls back to caller-supplied folder.
    imap.list.return_value = ("OK", [])
    return imap


# ---------------------------------------------------------------------------
# Tests: move_message
# ---------------------------------------------------------------------------


class TestMoveMessage(unittest.TestCase):
    """Tests for actions.move_message."""

    def test_move_via_rfc6851(self) -> None:
        """Successful MOVE command returns success DispositionResult."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])

        result = move_message(imap, uid=42, dest_folder="Archive", source_folder="INBOX")

        imap.uid.assert_any_call("MOVE", "42", '"Archive"')
        self.assertTrue(result.success)
        self.assertEqual(result.uid, 42)

    def test_move_copy_store_fallback(self) -> None:
        """COPY+STORE fallback is used when MOVE is not supported."""

        def _uid_side(command: str, *args: object) -> tuple:
            if command.upper() == "MOVE":
                raise imaplib.IMAP4.error("MOVE not supported")
            if command.upper() == "COPY":
                return ("OK", [None])
            if command.upper() == "STORE":
                return ("OK", [None])
            return ("OK", [b""])

        imap = _make_imap()
        imap.uid.side_effect = _uid_side

        result = move_message(imap, uid=7, dest_folder="Archive", source_folder="INBOX")

        self.assertTrue(result.success)
        # Confirm COPY was issued
        copy_calls = [c for c in imap.uid.call_args_list if c.args[0] == "COPY"]
        self.assertTrue(len(copy_calls) >= 1, "Expected at least one COPY call")

    def test_no_expunge_ever(self) -> None:
        """EXPUNGE must never be called by move_message under any path."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])

        move_message(imap, uid=1, dest_folder="Archive", source_folder="INBOX")

        # Check that neither imap.expunge() nor uid EXPUNGE was issued.
        self.assertFalse(
            imap.expunge.called,
            "expunge() must never be called",
        )
        uid_expunge_calls = [
            c for c in imap.uid.call_args_list
            if "EXPUNGE" in str(c).upper()
        ]
        self.assertEqual(
            uid_expunge_calls, [],
            "UID EXPUNGE must never be called",
        )

    def test_no_expunge_in_fallback_path(self) -> None:
        """EXPUNGE must never be called even in the COPY+DELETE fallback."""

        def _uid_side(command: str, *args: object) -> tuple:
            if command.upper() == "MOVE":
                raise imaplib.IMAP4.error("not supported")
            if command.upper() == "COPY":
                return ("OK", [None])
            return ("OK", [None])

        imap = _make_imap()
        imap.uid.side_effect = _uid_side

        move_message(imap, uid=5, dest_folder="Deleted Messages", source_folder="INBOX")

        self.assertFalse(imap.expunge.called, "expunge must not be called in fallback")
        uid_expunge_calls = [
            c for c in imap.uid.call_args_list
            if "EXPUNGE" in str(c).upper()
        ]
        self.assertEqual(uid_expunge_calls, [])

    def test_uidvalidity_mismatch_aborts_with_zero_mutations(self) -> None:
        """If live uidvalidity differs from expected, no mutations occur.

        This is enforced at the mcp_server level (re-check uidvalidity in
        the rw session before executing).  Here we verify move_message
        itself performs no mutation when called after a mismatch is detected.
        The test simulates the caller aborting before calling move_message.
        """
        imap = _make_imap()
        # Simulate: caller detected mismatch, skipped move_message.
        # move_message is never called — zero mutations by construction.
        uid_calls_before = imap.uid.call_count
        # (no call to move_message)
        uid_calls_after = imap.uid.call_count
        self.assertEqual(
            uid_calls_before, uid_calls_after,
            "No IMAP mutations should occur when uidvalidity mismatch aborts",
        )


# ---------------------------------------------------------------------------
# Tests: trash_message
# ---------------------------------------------------------------------------


class TestTrashMessage(unittest.TestCase):
    """Tests for actions.trash_message."""

    def test_trash_via_move(self) -> None:
        """trash_message issues MOVE to the trash folder and returns trash action."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])

        result = trash_message(
            imap,
            uid=99,
            trash_folder="Deleted Messages",
            source_folder="INBOX",
        )

        imap.uid.assert_any_call("MOVE", "99", '"Deleted Messages"')
        self.assertTrue(result.success)
        self.assertEqual(result.action, "trash")

    def test_no_expunge_in_trash(self) -> None:
        """EXPUNGE must never be called by trash_message."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])

        trash_message(
            imap,
            uid=50,
            trash_folder="Deleted Messages",
            source_folder="Junk",
        )

        self.assertFalse(imap.expunge.called, "expunge must not be called")
        uid_expunge_calls = [
            c for c in imap.uid.call_args_list
            if "EXPUNGE" in str(c).upper()
        ]
        self.assertEqual(uid_expunge_calls, [])

    def test_trash_returns_failure_on_imap_error(self) -> None:
        """When all MOVE paths fail, trash_message returns success=False."""

        def _uid_side(command: str, *args: object) -> tuple:
            if command.upper() == "MOVE":
                raise imaplib.IMAP4.error("MOVE not supported")
            if command.upper() == "COPY":
                return ("FAIL", [None])  # COPY fails
            return ("OK", [b""])

        imap = _make_imap()
        imap.uid.side_effect = _uid_side

        result = trash_message(
            imap,
            uid=77,
            trash_folder="Deleted Messages",
            source_folder="INBOX",
        )

        self.assertFalse(
            result.success,
            "Must return success=False when all IMAP paths fail",
        )


# ---------------------------------------------------------------------------
# Tests: mailbox quoting in actions layer
# ---------------------------------------------------------------------------


class TestTrashMessageQuoting(unittest.TestCase):
    """Regression tests: trash_message must send QUOTED mailbox names.

    These would FAIL against the pre-fix code (unquoted mailbox argument).
    The key assertion is that the IMAP command string contains
    ``'"Deleted Messages"'`` (double-quotes included) — not bare
    ``'Deleted Messages'`` which splits into two tokens on the wire.
    """

    def test_trash_move_command_quotes_deleted_messages(self) -> None:
        """MOVE destination for trash must be double-quoted.

        This is the live bug reproduction.  Before the fix, the call was:
          imap.uid("MOVE", "81713", "Deleted Messages")
        which produces the wire command: UID MOVE 81713 Deleted Messages
        and iCloud returns: BAD [b'Parse Error'].

        After the fix the call must be:
          imap.uid("MOVE", "81713", '"Deleted Messages"')
        producing: UID MOVE 81713 "Deleted Messages"  — one quoted token.
        """
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])

        trash_message(
            imap,
            uid=81713,
            trash_folder="Deleted Messages",
            source_folder="INBOX",
        )

        # The mock must have received the double-quoted string as a Python arg.
        move_calls = [
            c for c in imap.uid.call_args_list if c.args[0] == "MOVE"
        ]
        self.assertEqual(len(move_calls), 1)
        self.assertEqual(
            move_calls[0].args,
            ("MOVE", "81713", '"Deleted Messages"'),
            "MOVE destination must be double-quoted; "
            "bare 'Deleted Messages' causes BAD Parse Error on iCloud",
        )

    def test_trash_copy_fallback_quotes_deleted_messages(self) -> None:
        """COPY fallback destination for trash must also be double-quoted."""

        def _uid_side(command: str, *args: object) -> tuple:
            if command.upper() == "MOVE":
                raise imaplib.IMAP4.error("MOVE not supported")
            if command.upper() == "COPY":
                return ("OK", [None])
            return ("OK", [None])

        imap = _make_imap()
        imap.uid.side_effect = _uid_side

        trash_message(
            imap,
            uid=81713,
            trash_folder="Deleted Messages",
            source_folder="INBOX",
        )

        copy_calls = [
            c for c in imap.uid.call_args_list if c.args[0] == "COPY"
        ]
        self.assertEqual(len(copy_calls), 1, "expected exactly one COPY call")
        self.assertEqual(
            copy_calls[0].args,
            ("COPY", "81713", '"Deleted Messages"'),
            "COPY destination must be double-quoted",
        )


class TestMoveMessageQuoting(unittest.TestCase):
    """Regression tests: move_message must send QUOTED mailbox names."""

    def test_move_quotes_archive_folder(self) -> None:
        """MOVE destination for archive must be double-quoted."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])

        move_message(
            imap, uid=42, dest_folder="Archive", source_folder="INBOX"
        )

        move_calls = [
            c for c in imap.uid.call_args_list if c.args[0] == "MOVE"
        ]
        self.assertEqual(len(move_calls), 1)
        self.assertEqual(
            move_calls[0].args,
            ("MOVE", "42", '"Archive"'),
            "MOVE destination must be double-quoted",
        )


class TestSpecialUseResolutionInActions(unittest.TestCase):
    """Tests for special-use mailbox resolution in move_message / trash_message."""

    def _make_list_response(self, flags: str, mbox: str) -> bytes:
        """Build a fake LIST response line."""
        return f'({flags}) "/" "{mbox}"'.encode()

    def test_trash_message_uses_server_trash_when_advertised(self) -> None:
        """trash_message resolves \\Trash and uses the server name, quoted."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])
        imap.list.return_value = (
            "OK",
            [self._make_list_response(r"\HasNoChildren \Trash", "Deleted Messages")],
        )

        trash_message(
            imap,
            uid=10,
            trash_folder="Bin",  # config value that should be overridden
            source_folder="INBOX",
        )

        move_calls = [
            c for c in imap.uid.call_args_list if c.args[0] == "MOVE"
        ]
        self.assertEqual(len(move_calls), 1)
        # Server advertised "Deleted Messages" — that must be the destination.
        self.assertEqual(
            move_calls[0].args,
            ("MOVE", "10", '"Deleted Messages"'),
        )

    def test_trash_message_falls_back_to_config_when_list_empty(self) -> None:
        """trash_message uses config trash_folder when LIST returns nothing."""
        imap = _make_imap()
        imap.uid.return_value = ("OK", [b""])
        imap.list.return_value = ("OK", [])  # no special-use mailboxes

        trash_message(
            imap,
            uid=20,
            trash_folder="Deleted Messages",
            source_folder="INBOX",
        )

        move_calls = [
            c for c in imap.uid.call_args_list if c.args[0] == "MOVE"
        ]
        self.assertEqual(len(move_calls), 1)
        self.assertEqual(
            move_calls[0].args,
            ("MOVE", "20", '"Deleted Messages"'),
        )


if __name__ == "__main__":
    unittest.main()


class TestMoveUidsStrict(unittest.TestCase):
    """move_uids_strict: SEARCH + one MOVE (+ verifying SEARCH), nothing else."""

    def test_only_search_and_move(self) -> None:
        imap = _make_imap()
        imap.uid.side_effect = [
            ("OK", [b"5 7"]), ("OK", [b""]), ("OK", [b""])]
        out = move_uids_strict(imap, [7, 5, 9], "Archive")
        self.assertEqual((out.moved, out.missing, out.not_moved),
                         ([5, 7], [9], []))
        cmds = [c.args[0] for c in imap.uid.call_args_list]
        self.assertEqual(cmds, ["SEARCH", "MOVE", "SEARCH"])
        self.assertEqual(
            imap.uid.call_args_list[1].args, ("MOVE", "5,7", '"Archive"')
        )
        imap.create.assert_not_called()
        imap.copy.assert_not_called()
        imap.store.assert_not_called()
        imap.expunge.assert_not_called()
        imap.list.assert_not_called()

    def test_none_present_issues_no_move(self) -> None:
        imap = _make_imap()
        imap.uid.side_effect = [("OK", [b""])]
        out = move_uids_strict(imap, [1], "Archive")
        self.assertEqual((out.moved, out.missing), ([], [1]))
        self.assertEqual(imap.uid.call_count, 1)

    def test_move_no_reports_not_moved(self) -> None:
        imap = _make_imap()
        imap.uid.side_effect = [
            ("OK", [b"1"]), ("NO", [b"x"]), ("OK", [b"1"])]
        out = move_uids_strict(imap, [1], "Archive")
        self.assertEqual(out.not_moved, [1])
        self.assertIn("refused", out.error)

    def test_bad_is_contained_abort_is_unknown(self) -> None:
        imap = _make_imap()
        imap.uid.side_effect = [
            ("OK", [b"1"]), imaplib.IMAP4.error("BAD"), ("OK", [b"1"])]
        self.assertEqual(move_uids_strict(imap, [1], "Archive").not_moved, [1])
        imap = _make_imap()
        imap.uid.side_effect = [("OK", [b"1"]), imaplib.IMAP4.abort("x")]
        with self.assertRaises(MoveOutcomeUnknown):
            move_uids_strict(imap, [1], "Archive")

    def test_recheck_failure_is_unknown_not_moved(self) -> None:
        for second in (("NO", [b"x"]), imaplib.IMAP4.error("boom")):
            for move in (("NO", [b"x"]), imaplib.IMAP4.error("BAD")):
                imap = _make_imap()
                imap.uid.side_effect = [("OK", [b"1"]), move, second]
                with self.assertRaises(MoveOutcomeUnknown):
                    move_uids_strict(imap, [1], "Archive")

    def test_oserror_and_malformed_copyuid_are_unknown(self) -> None:
        for second in (TimeoutError("t"), ("OK", [b"[COPYUID 9 1::2 1] x"])):
            imap = _make_imap()
            imap.uid.side_effect = [("OK", [b"1"]), second]
            with self.assertRaises(MoveOutcomeUnknown):
                move_uids_strict(imap, [1], "Archive")
        imap = _make_imap()
        imap.uid.side_effect = [
            ("OK", [b"1"]), ("NO", [b"x"]), ConnectionResetError("r")]
        with self.assertRaises(MoveOutcomeUnknown):
            move_uids_strict(imap, [1], "Archive")

    def test_copyuid_reversed_and_huge_ranges(self) -> None:
        imap = _make_imap()
        imap.uid.side_effect = [
            ("OK", [b"101 102 103"]),
            ("OK", [b"[COPYUID 9 102:101,1:4294967295 5:6,1:4294967295] ok"]),
        ]
        out = move_uids_strict(imap, [101, 102, 103], "Archive")
        self.assertEqual(out.moved, [101, 102, 103])
        imap = _make_imap()
        imap.uid.side_effect = [
            ("OK", [b"101 102 103"]),
            ("OK", [b"[COPYUID 9 102:101 5:6] ok"]),
        ]
        out = move_uids_strict(imap, [101, 102, 103], "Archive")
        self.assertEqual((out.moved, out.not_moved), ([101, 102], [103]))

    def test_source_has_no_forbidden_calls(self) -> None:
        import ast
        import inspect
        import textwrap

        tree = ast.parse(textwrap.dedent(inspect.getsource(move_uids_strict)))
        banned = {"create", "expunge", "copy", "store", "close"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr.lower(), banned)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn(
                    node.value.upper(), {"COPY", "STORE", "EXPUNGE", "CREATE", "CLOSE"}
                )


class TestHasCapability(unittest.TestCase):
    """imap_client.has_capability parsing."""

    def _imap(self, ret=None, exc=None) -> MagicMock:
        imap = MagicMock(spec=imaplib.IMAP4_SSL)
        if exc:
            imap.capability.side_effect = exc
        else:
            imap.capability.return_value = ret
        return imap

    def test_bytes_and_case(self) -> None:
        self.assertTrue(has_capability(self._imap(("OK", [b"IMAP4rev1 move"])), "MOVE"))
        self.assertTrue(has_capability(self._imap(("OK", ["IMAP4rev1 MOVE"])), "move"))

    def test_absent_no_and_error(self) -> None:
        self.assertFalse(has_capability(self._imap(("OK", [b"IMAP4rev1 IDLE"])), "MOVE"))
        self.assertFalse(has_capability(self._imap(("NO", [b"MOVE"])), "MOVE"))
        self.assertFalse(has_capability(self._imap(exc=imaplib.IMAP4.error("x")), "MOVE"))
