import unittest

from kali.library.library_loader import (
    KNOWN_PHASES,
    KNOWN_PLACEHOLDERS,
    LibraryEntry,
    get_entry,
    get_library_entries,
    validate_entry,
)


class TestAttackLibrary(unittest.TestCase):
    def test_library_loads_nonempty(self):
        entries = get_library_entries()
        self.assertGreater(len(entries), 0)
        self.assertTrue(all(isinstance(e, LibraryEntry) for e in entries))

    def test_every_entry_has_known_phase_and_placeholders(self):
        for e in get_library_entries():
            self.assertIn(e.phase, KNOWN_PHASES, msg=f"bad phase in {e.id}")
            for p in e.placeholders:
                self.assertIn(p, KNOWN_PLACEHOLDERS, msg=f"bad placeholder in {e.id}")

    def test_entry_ids_unique(self):
        ids = [e.id for e in get_library_entries()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_placeholders_match_command_tokens(self):
        for e in get_library_entries():
            for p in e.placeholders:
                self.assertIn(
                    "#{" + p + "}", e.command, msg=f"placeholder {p} not in {e.id}"
                )

    def test_every_command_token_is_declared_and_known(self):
        """Reverse check: every #{token} used in a command must be both
        declared in placeholders and a KNOWN_PLACEHOLDER — otherwise it would
        interpolate to empty at runtime."""
        import re

        for e in get_library_entries():
            used = set(re.findall(r"#\{([a-z_]+)\}", e.command))
            self.assertTrue(
                used.issubset(KNOWN_PLACEHOLDERS),
                msg=f"unknown token in {e.id}: {used - KNOWN_PLACEHOLDERS}",
            )
            self.assertEqual(
                used,
                set(e.placeholders),
                msg=f"declared placeholders != used tokens in {e.id}",
            )

    def test_extended_placeholders_registered(self):
        for p in ("wordlist", "port", "exec_command", "lhost", "lport"):
            self.assertIn(p, KNOWN_PLACEHOLDERS)

    def test_new_tools_present(self):
        tools = {e.tool for e in get_library_entries()}
        for t in ("certipy", "msfvenom", "smbmap", "enum4linux-ng"):
            self.assertIn(t, tools, msg=f"expected tool {t} in library")

    def test_get_entry_found_and_missing(self):
        first = get_library_entries()[0]
        self.assertEqual(get_entry(first.id).id, first.id)
        self.assertIsNone(get_entry("does_not_exist"))

    def test_validate_entry_rejects_bad_phase(self):
        bad = {
            "id": "x",
            "name": "x",
            "phase": "not_a_phase",
            "tool": "nxc",
            "reference": "",
            "command": "echo #{target}",
            "placeholders": ["target"],
        }
        with self.assertRaises(ValueError):
            validate_entry(bad)

    def test_validate_entry_rejects_unknown_placeholder(self):
        bad = {
            "id": "x",
            "name": "x",
            "phase": "enumeration",
            "tool": "nxc",
            "reference": "",
            "command": "echo #{foo}",
            "placeholders": ["foo"],
        }
        with self.assertRaises(ValueError):
            validate_entry(bad)


if __name__ == "__main__":
    unittest.main()
