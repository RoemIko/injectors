import unittest

from kali.helpers import command_builder as cb


class TestSubstitute(unittest.TestCase):
    def test_substitutes_known_placeholders(self):
        out = cb.substitute_placeholders(
            "nxc smb #{target} -u #{username} -p #{password}",
            {"target": "10.0.0.5", "username": "bob", "password": "pw"},
        )
        self.assertEqual(out, "nxc smb 10.0.0.5 -u bob -p pw")

    def test_unresolved_placeholder_raises(self):
        with self.assertRaises(ValueError):
            cb.substitute_placeholders("echo #{domain}", {"target": "x"})


class TestNmap(unittest.TestCase):
    def test_quick_profile(self):
        cmd = cb.build_nmap(["10.0.0.5"], {"scan_profile": "quick"})
        self.assertEqual(cmd[0], "nmap")
        self.assertIn("10.0.0.5", cmd)
        self.assertIn("-T4", cmd)

    def test_ports_and_extra_args(self):
        cmd = cb.build_nmap(
            ["10.0.0.5"],
            {"scan_profile": "full", "ports": "80,443", "extra_args": "-sV"},
        )
        self.assertIn("-p", cmd)
        self.assertIn("80,443", cmd)
        self.assertIn("-sV", cmd)


class TestHydra(unittest.TestCase):
    def test_builds_service_target(self):
        cmd = cb.build_hydra(
            ["10.0.0.5"],
            {"service": "ssh", "username": "root", "password": "toor"},
        )
        self.assertEqual(cmd[0], "hydra")
        self.assertIn("-l", cmd)
        self.assertIn("root", cmd)
        self.assertIn("-p", cmd)
        self.assertIn("ssh://10.0.0.5", cmd)

    def test_wordlist_uses_capital_P(self):
        cmd = cb.build_hydra(
            ["10.0.0.5"], {"service": "ssh", "username": "root", "wordlist": "/rock.txt"}
        )
        self.assertIn("-P", cmd)
        self.assertIn("/rock.txt", cmd)


class TestImpacket(unittest.TestCase):
    def test_psexec_target_string(self):
        cmd = cb.build_impacket(
            "10.0.0.5",
            {"action": "psexec", "domain": "corp", "username": "adm", "password": "pw"},
        )
        self.assertEqual(cmd[0], "impacket-psexec")
        self.assertEqual(cmd[1], "corp/adm:pw@10.0.0.5")

    def test_getuserspns_request_flag(self):
        cmd = cb.build_impacket(
            "10.0.0.5",
            {"action": "GetUserSPNs", "domain": "corp", "username": "adm", "password": "pw"},
        )
        self.assertEqual(cmd[0], "impacket-GetUserSPNs")
        self.assertIn("-request", cmd)


class TestResponder(unittest.TestCase):
    def test_interface_and_analyze(self):
        cmd = cb.build_responder({"interface": "eth0", "analyze": True})
        self.assertEqual(cmd[0], "responder")
        self.assertIn("-I", cmd)
        self.assertIn("eth0", cmd)
        self.assertIn("-A", cmd)


class TestGeneric(unittest.TestCase):
    def test_library_entry_substituted(self):
        cmd = cb.build_generic(
            ["10.0.0.5"],
            {
                "library_id": "ad_enum_rid_brute",
                "username": "bob",
                "password": "pw",
            },
        )
        joined = " ".join(cmd)
        self.assertIn("--rid-brute", joined)
        self.assertIn("10.0.0.5", joined)
        self.assertNotIn("#{", joined)

    def test_freehand_overrides_library(self):
        cmd = cb.build_generic(
            ["10.0.0.5"], {"command": "whoami /all", "library_id": "ad_enum_rid_brute"}
        )
        self.assertEqual(cmd, ["whoami", "/all"])

    def test_missing_command_raises(self):
        with self.assertRaises(ValueError):
            cb.build_generic(["10.0.0.5"], {})


class TestRedaction(unittest.TestCase):
    def test_redact_content_masks_secrets(self):
        red = cb.redact_content({"username": "bob", "password": "pw", "service": "ssh"})
        self.assertEqual(red["password"], "***")
        self.assertEqual(red["service"], "ssh")

    def test_redact_cmd_masks_flag_values(self):
        red = cb.redact_cmd(["hydra", "-l", "root", "-p", "toor", "ssh://x"])
        self.assertEqual(red, ["hydra", "-l", "root", "-p", "***", "ssh://x"])


if __name__ == "__main__":
    unittest.main()
