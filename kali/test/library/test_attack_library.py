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
