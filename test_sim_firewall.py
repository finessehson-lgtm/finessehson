import contextlib
import csv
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
        self.log_path = Path(self.temp_dir.name) / "firewall_log.csv"
        self.rules_file_override = patch.object(sim_firewall, "RULES_FILE", self.rules_path)
        self.log_file_override = patch.object(sim_firewall, "LOG_FILE", self.log_path)
        self.rate_limiter_override = patch.object(
            sim_firewall, "RATE_LIMITER", sim_firewall.IpRateLimiter()
        )
        self.rules_file_override.start()
        self.log_file_override.start()
        self.rate_limiter_override.start()

    def tearDown(self):
        self.rate_limiter_override.stop()
        self.log_file_override.stop()
        self.rules_file_override.stop()
        self.temp_dir.cleanup()

    def test_missing_file_creates_default_any_protocol_rules(self):
        rules = sim_firewall.load_rules()

        self.assertEqual(len(rules), 9)
        self.assertEqual(
            [rule["ip"] for rule in rules[:7]],
            [
                "192.168.1.1",
                "192.168.1.4",
                "192.168.1.9",
                "192.168.1.13",
                "192.168.1.16",
                "192.168.1.19",
                "192.168.1.25",
            ],
        )
        self.assertTrue(all(rule["action"] == "block" for rule in rules[:7]))
        self.assertEqual(
            rules[7:],
            [
                sim_firewall.make_rule("192.168.1.0/24", "tcp", 80, "allow"),
                sim_firewall.make_rule("192.168.1.0/24", "tcp", 443, "allow"),
            ],
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.2", "tcp", 80, rules),
            "allow",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.2", "tcp", 443, rules),
            "allow",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.2", "tcp", 22, rules),
            "block",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.2", "udp", 80, rules),
            "block",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.1", "tcp", 80, rules),
            "block",
        )
        self.assertTrue(self.rules_path.exists())

    def test_first_matching_rule_wins_across_protocol_and_port(self):
        rules = [
            sim_firewall.make_rule("192.168.1.16/28", "tcp", 443, "allow"),
            sim_firewall.make_rule("192.168.1.0/24", "any", "any", "block"),
        ]

        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.17", "tcp", 443, rules),
            "allow",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.17", "tcp", 80, rules),
            "block",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.1.17", "udp", 443, rules),
            "block",
        )
        self.assertEqual(
            sim_firewall.check_firewall_rules("192.168.2.17", "tcp", 443, rules),
            "block",
        )

    def test_unmatched_packet_is_blocked(self):
        self.assertEqual(
            sim_firewall.check_firewall_rules("203.0.113.1", "udp", 53, []),
            "block",
        )

    def test_add_rule_inserts_at_selected_position_and_saves(self):
        rules = [sim_firewall.make_rule("192.168.1.0/24", action="block")]
        prompts = ["192.168.1.16/28", "tcp", "443", "allow", "1"]
        with patch("builtins.input", side_effect=prompts):
            with contextlib.redirect_stdout(io.StringIO()):
                sim_firewall.add_rule(rules)

        self.assertEqual(rules[0]["ip"], "192.168.1.16/28")
        self.assertEqual(rules[0]["protocol"], "tcp")
        self.assertEqual(rules[0]["port"], 443)
        with self.rules_path.open("r", encoding="utf-8") as file:
            self.assertEqual(json.load(file), rules)

    def test_remove_rule_by_number_saves_remaining_order(self):
        rules = [
            sim_firewall.make_rule("192.168.1.0/24", action="block"),
            sim_firewall.make_rule("192.168.2.0/24", action="allow"),
        ]
        with patch("builtins.input", return_value="2"):
            with contextlib.redirect_stdout(io.StringIO()):
                sim_firewall.remove_rule(rules)

        self.assertEqual([rule["ip"] for rule in rules], ["192.168.1.0/24"])
        with self.rules_path.open("r", encoding="utf-8") as file:
            self.assertEqual(json.load(file), rules)

    def test_packet_test_uses_single_ip_protocol_and_port(self):
        rules = [sim_firewall.make_rule("192.168.1.0/24", "tcp", 443, "block")]
        output = io.StringIO()
        with patch("builtins.input", side_effect=["192.168.1.17", "tcp", "443"]):
            with contextlib.redirect_stdout(output):
                sim_firewall.test_ip(rules)

        self.assertIn("Protocol: tcp, Port: 443, Action: block", output.getvalue())
        with self.log_path.open("r", encoding="utf-8", newline="") as file:
            row = next(csv.DictReader(file))
        self.assertEqual(row["rule_number"], "1")
        self.assertEqual(row["IP"], "192.168.1.17")
        self.assertEqual(row["port"], "443")
        self.assertEqual(row["reason"], "")

    def test_test_ip_logs_default_decision(self):
        with patch("builtins.input", side_effect=["203.0.113.8", "udp", "53"]):
            with contextlib.redirect_stdout(io.StringIO()):
                sim_firewall.test_ip([])

        with self.log_path.open("r", encoding="utf-8", newline="") as file:
            row = next(csv.DictReader(file))
        self.assertEqual(row["action"], "block")
        self.assertEqual(row["rule_number"], "default")
        self.assertEqual(row["reason"], "")


    def test_packet_test_rejects_a_cidr_instead_of_single_ip(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="192.168.1.0/28"):
            with contextlib.redirect_stdout(output):
                sim_firewall.test_ip([])

        self.assertIn("Invalid IPv4 address", output.getvalue())

    def test_simulation_reports_protocol_and_destination_port(self):
        output = io.StringIO()
        def fixed_choice(options):
            if options == ("tcp", "udp"):
                return "tcp"
            return 80

        with patch.object(sim_firewall.random, "random", return_value=0.5):
            with patch.object(sim_firewall.random, "choice", side_effect=fixed_choice):
                with patch.object(sim_firewall.random, "randint", return_value=9):
                    with contextlib.redirect_stdout(output):
                        sim_firewall.run_simulation([])

        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 12)
        self.assertTrue(all("Protocol:" in line and "Port:" in line for line in lines))
        self.assertTrue(all("Protocol: tcp, Port: 80" in line for line in lines))

        with self.log_path.open("r", encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        self.assertEqual(len(rows), 12)
        self.assertTrue(all(row["rule_number"] == "default" for row in rows))
        self.assertTrue(all(row["port"] == "80" for row in rows))
        self.assertEqual(
            list(rows[0]),
            ["time", "IP", "protocol", "port", "action", "rule_number", "reason"],
        )

    def test_summary_handles_missing_empty_and_header_only_logs(self):
        for prepare_log in (
            lambda: None,
            lambda: self.log_path.touch(),
            lambda: self.log_path.write_text("action,IP,port\n", encoding="utf-8"),
        ):
            with self.subTest(prepare_log=prepare_log):
                self.log_path.unlink(missing_ok=True)
                prepare_log()
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    sim_firewall.summarize_log()
                self.assertIn("No firewall log entries to summarize.", output.getvalue())

    def test_rate_limit_blocks_sixth_request_and_expires_after_60_seconds(self):
        class FakeClock:
            now = 0.0

            def __call__(self):
                return self.now

        clock = FakeClock()
        limiter = sim_firewall.IpRateLimiter(clock=clock)
        allow_rule = [sim_firewall.make_rule("203.0.113.8", "tcp", 443, "allow")]

        for _ in range(5):
            decision = sim_firewall.get_firewall_decision(
                "203.0.113.8", "tcp", 443, allow_rule, limiter
            )
            self.assertEqual(decision, ("allow", 1, ""))

        limited_decision = sim_firewall.get_firewall_decision(
            "203.0.113.8", "tcp", 443, allow_rule, limiter
        )
        self.assertEqual(limited_decision, ("block", 1, "rate_limit"))
        sim_firewall.log_decision("203.0.113.8", "tcp", 443, *limited_decision)

        clock.now = 59.9
        self.assertEqual(
            sim_firewall.get_firewall_decision(
                "203.0.113.8", "tcp", 443, allow_rule, limiter
            ),
            ("block", 1, "rate_limit"),
        )
        clock.now = 60.0
        self.assertEqual(
            sim_firewall.get_firewall_decision(
                "203.0.113.8", "tcp", 443, allow_rule, limiter
            ),
            ("allow", 1, ""),
        )

        with self.log_path.open("r", encoding="utf-8", newline="") as file:
            row = list(csv.DictReader(file))[-1]
        self.assertEqual(row["reason"], "rate_limit")

    def test_rate_limit_is_per_ip(self):
        class FakeClock:
            def __call__(self):
                return 0.0

        limiter = sim_firewall.IpRateLimiter(clock=FakeClock())
        rules = [sim_firewall.make_rule("203.0.113.0/24", "any", "any", "allow")]
        for _ in range(5):
            sim_firewall.get_firewall_decision("203.0.113.8", "tcp", 443, rules, limiter)

        self.assertEqual(
            sim_firewall.get_firewall_decision("203.0.113.9", "tcp", 443, rules, limiter),
            ("allow", 1, ""),
        )

    def test_burst_demo_shows_allow_then_rate_limit_and_logs_events(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="203.0.113.8"):
            with contextlib.redirect_stdout(output):
                sim_firewall.simulate_rate_limit_burst([])

        lines = output.getvalue().splitlines()[1:]
        self.assertEqual(sum("Action: allow" in line for line in lines), 5)
        self.assertEqual(sum("Reason: rate_limit" in line for line in lines), 3)
        with self.log_path.open("r", encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        self.assertEqual(len(rows), 8)
        self.assertEqual(sum(row["reason"] == "rate_limit" for row in rows), 3)

    def test_log_writer_preserves_old_rows_when_adding_reason_column(self):
        legacy_fields = ["time", "IP", "protocol", "port", "action", "rule_number"]
        with self.log_path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=legacy_fields)
            writer.writeheader()
            writer.writerow(
                {
                    "time": "2026-12-28T12:00:00+00:00",
                    "IP": "192.0.2.1",
                    "protocol": "tcp",
                    "port": 80,
                    "action": "allow",
                    "rule_number": 1,
                }
            )

        sim_firewall.log_decision("192.0.2.2", "tcp", 443, "block", 2, "rate_limit")

        with self.log_path.open("r", encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        self.assertEqual(rows[0]["reason"], "")
        self.assertEqual(rows[1]["reason"], "rate_limit")

    def test_summary_counts_decisions_and_lists_top_five_blocked_items(self):
        blocked_events = [
            ("192.0.2.1", 80),
            ("192.0.2.1", 80),
            ("192.0.2.1", 80),
            ("192.0.2.2", 443),
            ("192.0.2.2", 443),
            ("192.0.2.3", 22),
            ("192.0.2.4", 22),
            ("192.0.2.5", 53),
            ("192.0.2.6", 23),
            ("192.0.2.7", 21),
        ]
        with self.log_path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=["time", "IP", "protocol", "port", "action", "rule_number"],
            )
            writer.writeheader()
            for ip, port in blocked_events:
                writer.writerow(
                    {
                        "time": "2026-12-28T12:00:00+00:00",
                        "IP": ip,
                        "protocol": "tcp",
                        "port": port,
                        "action": "block",
                        "rule_number": "1",
                    }
                )
            writer.writerow(
                {
                    "time": "2026-12-28T12:00:00+00:00",
                    "IP": "198.51.100.1",
                    "protocol": "tcp",
                    "port": 443,
                    "action": "allow",
                    "rule_number": "2",
                }
            )

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            sim_firewall.summarize_log()
        report = output.getvalue()

        self.assertIn("Total allowed: 1", report)
        self.assertIn("Total blocked: 10", report)
        self.assertIn("192.0.2.1: 3", report)
        self.assertIn("192.0.2.2: 2", report)
        self.assertIn("80: 3", report)
        self.assertIn("443: 2", report)
        self.assertNotIn("192.0.2.7", report)
        self.assertNotIn("21: 1", report)
        self.assertNotIn("198.51.100.1", report)

    def test_menu_option_shows_log_summary(self):
        output = io.StringIO()
        with patch.object(sim_firewall, "load_rules", return_value=[]):
            with patch("builtins.input", side_effect=["6", "8"]):
                with contextlib.redirect_stdout(output):
                    sim_firewall.main()

        self.assertIn("No firewall log entries to summarize.", output.getvalue())

    def test_legacy_rules_are_backed_up_converted_and_sorted_by_specificity(self):
        old_data = (
            '{"192.168.1.0/24": "block", "192.168.1.16/28": "allow", '
            '"192.168.1.17": "block"}\n'
        ).encode("utf-8")
        self.rules_path.write_bytes(old_data)

        with contextlib.redirect_stdout(io.StringIO()):
            rules = sim_firewall.load_rules()

        self.assertEqual(
            [rule["ip"] for rule in rules],
            ["192.168.1.17", "192.168.1.16/28", "192.168.1.0/24"],
        )
        self.assertTrue(all(rule["protocol"] == "any" for rule in rules))
        self.assertTrue(all(rule["port"] == "any" for rule in rules))
        self.assertEqual(
            self.rules_path.with_name("firewall_rules.json.backup").read_bytes(), old_data
        )
        self.assertIsInstance(json.loads(self.rules_path.read_text(encoding="utf-8")), list)

    def test_migration_uses_an_unused_backup_name(self):
        old_data = '{"192.168.1.1": "block"}'.encode("utf-8")
        self.rules_path.write_bytes(old_data)
        first_backup = self.rules_path.with_name("firewall_rules.json.backup")
        first_backup.write_text("keep this backup", encoding="utf-8")

        with contextlib.redirect_stdout(io.StringIO()):
            sim_firewall.load_rules()

        self.assertEqual(first_backup.read_text(encoding="utf-8"), "keep this backup")
        self.assertEqual(
            self.rules_path.with_name("firewall_rules.json.backup.1").read_bytes(), old_data
        )

    def test_ordered_rules_load_and_save_without_reordering(self):
        expected = [
            sim_firewall.make_rule("192.168.1.16/28", "tcp", 443, "allow"),
            sim_firewall.make_rule("192.168.1.0/24", "any", "any", "block"),
        ]
        with self.rules_path.open("w", encoding="utf-8") as file:
            json.dump(expected, file)

        rules = sim_firewall.load_rules()
        sim_firewall.save_rules(rules)

        self.assertEqual(sim_firewall.load_rules(), expected)

    def test_loading_existing_ordered_file_does_not_modify_it(self):
        original_data = json.dumps(
            [sim_firewall.make_rule("192.168.1.1", "tcp", 80, "block")],
            indent=2,
        ).encode("utf-8")
        self.rules_path.write_bytes(original_data)

        sim_firewall.load_rules()

        self.assertEqual(self.rules_path.read_bytes(), original_data)


if __name__ == "__main__":
    unittest.main()
