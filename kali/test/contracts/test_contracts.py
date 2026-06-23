import unittest

from kali.contracts import CONTRACT_TYPE, parse_contract_id


class TestParseContractId(unittest.TestCase):
    def test_known_ids(self):
        self.assertEqual(parse_contract_id("kali_nmap").tool, "nmap")
        self.assertEqual(parse_contract_id("kali_hydra").tool, "hydra")
        self.assertEqual(parse_contract_id("kali_impacket").tool, "impacket")
        self.assertEqual(parse_contract_id("kali_responder").tool, "responder")
        self.assertEqual(parse_contract_id("kali_generic").tool, "generic")

    def test_new_tool_contract_ids(self):
        self.assertEqual(parse_contract_id("kali_netexec").tool, "netexec")
        self.assertEqual(parse_contract_id("kali_enum4linux").tool, "enum4linux")
        self.assertEqual(parse_contract_id("kali_smbmap").tool, "smbmap")
        self.assertEqual(parse_contract_id("kali_certipy").tool, "certipy")
        self.assertEqual(parse_contract_id("kali_bloodhound").tool, "bloodhound")
        self.assertEqual(parse_contract_id("kali_msfvenom").tool, "msfvenom")

    def test_unknown_id_raises(self):
        with self.assertRaises(ValueError):
            parse_contract_id("kali_unknown")
        with self.assertRaises(ValueError):
            parse_contract_id("netexec_smb")

    def test_contract_type_constant(self):
        self.assertEqual(CONTRACT_TYPE, "openaev_kali")


if __name__ == "__main__":
    unittest.main()
