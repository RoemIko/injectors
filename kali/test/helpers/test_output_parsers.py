import unittest

from kali.helpers import output_parsers as op

NMAP_OUT = """\
Nmap scan report for 10.0.0.5
Host is up (0.0010s latency).
PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  closed https
"""

HYDRA_OUT = """\
[22][ssh] host: 10.0.0.5   login: root   password: toor
1 of 1 target successfully completed
"""

RESPONDER_OUT = """\
[SMB] NTLMv2-SSP Hash : victim::CORP:1122334455667788:AAAA:BBBB
[HTTP] Basic Client   : 10.0.0.9
"""


class TestParsers(unittest.TestCase):
    def test_nmap_open_ports(self):
        out = op.parse_nmap(NMAP_OUT)
        self.assertIn("22/ssh", out["open_ports"])
        self.assertIn("80/http", out["open_ports"])
        self.assertNotIn("443/https", out["open_ports"])

    def test_hydra_found_credentials(self):
        out = op.parse_hydra(HYDRA_OUT)
        self.assertEqual(len(out["credentials"]), 1)
        self.assertEqual(out["credentials"][0]["login"], "root")
        self.assertEqual(out["credentials"][0]["password"], "toor")

    def test_responder_captured_hashes(self):
        out = op.parse_responder(RESPONDER_OUT)
        self.assertEqual(len(out["captured_hashes"]), 1)
        self.assertIn("victim", out["captured_hashes"][0])

    def test_generic_passthrough(self):
        out = op.parse_generic("anything here")
        self.assertEqual(out["text"], "anything here")

    def test_dispatch_unknown_contract_is_generic(self):
        res = op.parse("hello", "nope")
        self.assertEqual(res["outputs"]["text"], "hello")

    def test_dispatch_nmap(self):
        res = op.parse(NMAP_OUT, "nmap")
        self.assertIn("22/ssh", res["outputs"]["open_ports"])

    # FIX 4: parsers must also emit 'text' key so declared contract output is populated
    def test_nmap_parser_includes_text(self):
        """FIX 4: parse_nmap must return both open_ports AND text"""
        out = op.parse_nmap(NMAP_OUT)
        self.assertIn("open_ports", out)
        self.assertIn("text", out)

    def test_responder_parser_includes_text(self):
        """FIX 4: parse_responder must return both captured_hashes AND text"""
        out = op.parse_responder(RESPONDER_OUT)
        self.assertIn("captured_hashes", out)
        self.assertIn("text", out)


if __name__ == "__main__":
    unittest.main()
