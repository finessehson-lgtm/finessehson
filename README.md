# Python Firewall Simulator

[![Tests](https://github.com/finessehson-lgtm/finessehson/actions/workflows/tests.yml/badge.svg)](https://github.com/finessehson-lgtm/finessehson/actions/workflows/tests.yml)

A lightweight command-line firewall simulation written in Python. Users create their own allow and block rules, which are saved in a local JSON file. The project also generates random IP addresses and demonstrates basic firewall rule matching and traffic simulation.

## Features

- Interactive rule editor
- Add, remove, list, and test firewall rules
- Use individual IPv4 addresses or CIDR ranges in firewall rules
- Match TCP, UDP, or any protocol and a destination port or any port
- Apply rules in list order; the first matching rule wins
- Choose where a new rule is inserted and remove rules by number
- Save rules between runs in a JSON file
- Log tested and simulated decisions to CSV
- Temporarily block an IP after more than five requests in ten seconds
- Simulate traffic with random IP addresses, protocols, and ports
- Favor common service ports in generated traffic
- Default block behavior for unmatched traffic
- Default TCP allow rules for ports 80 and 443 on `192.168.1.0/24`
- Simple menu-based command-line interface
- No external dependencies

## Requirements

- Python 3.9 or newer

## Getting Started

Clone the repository:

```bash
git clone https://github.com/finessehson-lgtm/finessehson.git
cd finessehson
```

Run the simulator:

```bash
python -u sim_firewall.py
```

## Using the Rule Editor

Select an option from the menu by entering its number and pressing **Enter**:

```text
1. List rules
2. Add rule
3. Remove rule by number
4. Test IP address
5. Run traffic simulation
6. Summarize firewall log
7. Simulate rate-limit burst
8. Exit
```

### Example

```text
Choose an option: 2
Enter IPv4 address or CIDR range: 192.168.1.0/28
Enter protocol (tcp/udp/any): tcp
Enter destination port (1-65535/any): 443
Enter action (block/allow): block
Enter rule position (1-8): 1
Rule added at position 1 and saved.

Choose an option: 4
Enter IP address to test: 192.168.1.5
Enter protocol (tcp/udp): tcp
Enter destination port (1-65535): 443
IP: 192.168.1.5, Protocol: tcp, Port: 443, Action: block
```

Rules can use one IPv4 address or a CIDR range. Each rule also sets a protocol (`tcp`, `udp`, or `any`), a destination port (`1` to `65535` or `any`), and an action (`block` or `allow`). Rules are checked from top to bottom, and the first rule matching all fields decides the result. The test-IP option takes one IPv4 address plus a TCP/UDP protocol and destination port.

To view all configured rules, enter `1`:

```text
================ FIREWALL RULES =================
Total rules: 1
  192.168.1.50: block
================================================
```

## The Rules File

Rules are saved in order in `firewall_rules.json` next to `sim_firewall.py`. Each rule is a small record with an IP or range, protocol, destination port, and action.

For example:

```json
[
  {
    "ip": "192.168.1.0/28",
    "protocol": "tcp",
    "port": 443,
    "action": "block"
  },
  {
    "ip": "192.168.1.60",
    "protocol": "any",
    "port": "any",
    "action": "allow"
  }
]
```

The list order matters: a rule at the top gets checked first. When a new rules file is created, it starts with the seven individual blocked addresses, followed by TCP allow rules for ports 80 and 443 across `192.168.1.0/24`. The specific blocks come first, so they still block those addresses even on the allowed ports. If no rule matches, traffic is blocked.

## Decision Log

The **Test IP** option and every packet in the traffic simulation append a row to `firewall_log.csv`. Each row includes a UTC timestamp, IP address, protocol, destination port, decision, matching rule number, and reason. Rate-limited decisions use the reason `rate_limit`; other decisions leave the reason blank. If no rule matches, the rule number is recorded as `default`.

The simulation chooses one of the common ports `22`, `23`, `53`, `80`, or `443` 90% of the time. The remaining 10% uses a random port. The generated CSV log and rule-file backups are excluded from Git by `.gitignore`.

Choose **6. Summarize firewall log** to see the total allowed and blocked events, plus the five IP addresses and destination ports blocked most often. If the log is missing or has no entries, the program says there is nothing to summarize. Only blocked events are included in the IP and port rankings.

## Rate Limiting

The simulator tracks requests by source IP. More than five requests within a rolling ten-second window causes that IP to be blocked for 60 seconds, even if a firewall rule would allow the request. The cooldown is kept in memory and resets when the program exits.

Choose **7. Simulate rate-limit burst** and enter an IPv4 address to send eight quick TCP requests to port 443. For the demo, the program temporarily allows that address and does not save the temporary rule. The first five requests should be allowed; later requests should show `Reason: rate_limit` and be logged as blocked.

When the program finds the old dictionary-style file, it first saves a backup named `firewall_rules.json.backup` (or the next unused numbered backup name), then converts old entries with protocol and port set to `any`. Existing ordered rule files are loaded without being rewritten.

## How It Works

1. When the program starts, it reads its ordered rules from `firewall_rules.json`, or creates seven specific block rules and two TCP web-port allow rules if the file is missing.
2. Adding a rule inserts it at the chosen position; removing a rule uses its displayed number. Changes are saved to the JSON file.
3. When an old dictionary-style file is found, the program makes a backup before converting its rules to the new format.
4. For each packet, `check_firewall_rules()` checks IP range, protocol, and destination port in order. The first matching rule decides; if nothing matches, traffic is blocked.
5. Test and simulation decisions are appended to `firewall_log.csv`, including the matching rule number or `default`, and the `rate_limit` reason when the cooldown applies.

## Project Structure

```text
.
├── sim_firewall.py
├── test_sim_firewall.py
├── README.md
├── firewall_rules.json
├── firewall_log.csv  (created when the first decision is logged)
└── .gitignore
```

## Limitations

- This is an educational simulation, not an operating-system or network firewall.
- The random address generator uses a maximum host value of 30.

## Future Improvements

- Add traffic logs and statistics
- Create a graphical or web-based dashboard

## License

This project is intended for educational use. Add a license file if you plan to distribute or reuse the project publicly.
