import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sim_firewall


class FirewallRuleTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.rules_path = Path(self.temp_dir.name) / "firewall_rules.json"
        self.rules_file_override = patch.object(sim_firewall, "RULES_FILE", self.rules_path)
        self.rules_file_override.start()

    def tearDown(self):
        self.rules_file_override.stop()
        self.temp_dir.cleanup()

    def test_missing_file_creates_default_rules(self):
        expected = {
            "192.168.1.1": "block",
            "192.168.1.4": "block",
            "192.168.1.9": "block",
            "192.168.1.13": "block",
            "192.168.1.16": "block",
            "192.168.1.19": "block",
            "192.168.1.25": "block",
        }

        self.assertEqual(sim_firewall.load_rules(), expected)
        self.assertTrue(self.rules_path.exists())

    def test_existing_single_address_rule_still_loads_and_matches(self):
        with self.rules_path.open("w", encoding="utf-8") as file:
            json.dump({"192.168.1.1": "block"}, file)

        rules = sim_firewall.load_rules()

        self.assertEqual(rules, {"192.168.1.1": "block"})
        self.assertEqual(sim_firewall.check_firewall_rules("192.168.1.1", rules), "block")

    def test_cidr_rule_matches_addresses_in_range_only(self):
        rules = {"192.168.1.0/28": "block"}

        self.assertEqual(sim_firewall.check_firewall_rules("192.168.1.14", rules), "block")
        self.assertEqual(sim_firewall.check_firewall_rules("192.168.1.20", rules), "allow")

    def test_most_specific_matching_rule_wins(self):
        rules = {
            "192.168.1.16/28": "allow",
            "192.168.1.17": "block",
            "192.168.1.0/24": "block",
        }

        self.assertEqual(sim_firewall.check_firewall_rules("192.168.1.18", rules), "allow")
        self.assertEqual(sim_firewall.check_firewall_rules("192.168.1.17", rules), "block")

    def test_add_cidr_rule_normalizes_and_saves(self):
        rules = {}
        output = io.StringIO()
        with patch("builtins.input", side_effect=["192.168.1.3/28", "block"]):
            with contextlib.redirect_stdout(output):
                sim_firewall.add_rule(rules)

        expected = {"192.168.1.0/28": "block"}
        self.assertEqual(rules, expected)
        with self.rules_path.open("r", encoding="utf-8") as file:
            self.assertEqual(json.load(file), expected)
        self.assertEqual(sim_firewall.load_rules(), expected)

    def test_remove_cidr_rule_by_equivalent_range_and_save(self):
        rules = {"192.168.1.0/28": "block"}
        sim_firewall.save_rules(rules)
        with patch("builtins.input", return_value="192.168.1.3/28"):
            with contextlib.redirect_stdout(io.StringIO()):
                sim_firewall.remove_rule(rules)

        self.assertEqual(rules, {})
        self.assertEqual(sim_firewall.load_rules(), {})

    def test_load_and_save_preserve_existing_and_cidr_rules(self):
        expected = {
            "192.168.1.1": "block",
            "192.168.1.16/28": "allow",
        }
        with self.rules_path.open("w", encoding="utf-8") as file:
            json.dump(expected, file)

        rules = sim_firewall.load_rules()
        sim_firewall.save_rules(rules)

        self.assertEqual(sim_firewall.load_rules(), expected)

    def test_test_ip_rejects_cidr_input(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="192.168.1.0/28"):
            with contextlib.redirect_stdout(output):
                sim_firewall.test_ip({})

        self.assertIn("Invalid IPv4 address", output.getvalue())


if __name__ == "__main__":
    unittest.main()
