import csv
import os
from collections import Counter
import ipaddress
import json
import random  # Used to generate random IP addresses and numbers.
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


RULES_FILE = Path(__file__).with_name("firewall_rules.json")
LOG_FILE = Path(__file__).with_name("firewall_log.csv")
COMMON_PORTS = (22, 23, 53, 80, 443)
LOG_FIELDS = ("time", "IP", "protocol", "port", "action", "rule_number", "reason")


class IpRateLimiter:
    def __init__(self, clock=None, max_requests=5, window_seconds=10, block_seconds=60):
        self.clock = clock or time.monotonic
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.block_seconds = block_seconds
        self.request_times = {}
        self.blocked_until = {}

    def should_block(self, ip):
        now = self.clock()
        blocked_until = self.blocked_until.get(ip)
        if blocked_until is not None:
            if now < blocked_until:
                return True
            del self.blocked_until[ip]

        timestamps = self.request_times.setdefault(ip, [])
        timestamps[:] = [
            timestamp
            for timestamp in timestamps
            if now - timestamp < self.window_seconds
        ]
        if len(timestamps) >= self.max_requests:
            self.blocked_until[ip] = now + self.block_seconds
            return True

        timestamps.append(now)
        return False


RATE_LIMITER = IpRateLimiter()


def generate_random_ip():
    # Build an IP address using a random number for the last section.
    return f"192.168.1.{random.randint(0,30)}"


def is_valid_ipv4(ip):
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ipaddress.AddressValueError:
        return False


def parse_rule_network(rule):
    if "/" in rule:
        return ipaddress.IPv4Network(rule, strict=False)
    return ipaddress.IPv4Network(f"{ipaddress.IPv4Address(rule)}/32")


def normalize_firewall_rule(rule):
    if not isinstance(rule, str):
        return None

    try:
        network = parse_rule_network(rule)
    except ValueError:
        return None

    if "/" in rule:
        return str(network)
    return str(network.network_address)


def normalize_protocol(protocol):
    if not isinstance(protocol, str):
        return None
    protocol = protocol.strip().lower()
    if protocol in ("tcp", "udp", "any"):
        return protocol
    return None


def normalize_port(port):
    if isinstance(port, str):
        port = port.strip().lower()
        if port == "any":
            return "any"
        if not port.isdecimal():
            return None
        port = int(port)
    elif isinstance(port, bool) or not isinstance(port, int):
        return None

    if 1 <= port <= 65535:
        return port
    return None


def normalize_rule(rule):
    if not isinstance(rule, dict):
        return None

    ip_range = normalize_firewall_rule(rule.get("ip"))
    protocol = normalize_protocol(rule.get("protocol"))
    port = normalize_port(rule.get("port"))
    action = rule.get("action")
    if action not in ("block", "allow"):
        return None
    if ip_range is None or protocol is None or port is None:
        return None

    return {
        "ip": ip_range,
        "protocol": protocol,
        "port": port,
        "action": action,
    }


def make_rule(ip_range, protocol="any", port="any", action="block"):
    return {
        "ip": ip_range,
        "protocol": protocol,
        "port": port,
        "action": action,
    }


def check_firewall_rules(ip, protocol, port, rules):
    return get_firewall_decision(ip, protocol, port, rules)[0]


def get_firewall_decision(ip, protocol, port, rules, rate_limiter=None):
    address = ipaddress.IPv4Address(ip)
    action = "block"
    matched_rule = "default"
    for rule_number, rule in enumerate(rules, start=1):
        network = parse_rule_network(rule["ip"])
        protocol_matches = rule["protocol"] == "any" or rule["protocol"] == protocol
        port_matches = rule["port"] == "any" or rule["port"] == port
        if address in network and protocol_matches and port_matches:
            action = rule["action"]
            matched_rule = rule_number
            break

    limiter = RATE_LIMITER if rate_limiter is None else rate_limiter
    if limiter.should_block(ip):
        return "block", matched_rule, "rate_limit"
    return action, matched_rule, ""


def ensure_log_schema():
    if not LOG_FILE.exists() or LOG_FILE.stat().st_size == 0:
        return

    with LOG_FILE.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        existing_fields = reader.fieldnames
        if existing_fields == list(LOG_FIELDS):
            return
        if not existing_fields:
            return
        old_rows = list(reader)

    fieldnames = list(LOG_FIELDS)
    fieldnames.extend(field for field in existing_fields if field not in fieldnames)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="",
            dir=LOG_FILE.parent,
            prefix=f"{LOG_FILE.name}.",
            suffix=".tmp",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            writer = csv.DictWriter(file, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for row in old_rows:
                writer.writerow({field: row.get(field, "") for field in fieldnames})
        os.replace(temporary_path, LOG_FILE)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def log_decision(ip, protocol, port, action, rule_number, reason=""):
    ensure_log_schema()
    log_exists = LOG_FILE.exists() and LOG_FILE.stat().st_size > 0

    with LOG_FILE.open("a", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=LOG_FIELDS)
        if not log_exists:
            writer.writeheader()
        writer.writerow(
            {
                "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "IP": ip,
                "protocol": protocol,
                "port": port,
                "action": action,
                "rule_number": rule_number,
                "reason": reason,
            }
        )


def summarize_log():
    if not LOG_FILE.exists() or LOG_FILE.stat().st_size == 0:
        print("No firewall log entries to summarize.")
        return

    total_allowed = 0
    total_blocked = 0
    blocked_ips = Counter()
    blocked_ports = Counter()

    with LOG_FILE.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames:
            print("No firewall log entries to summarize.")
            return

        for row in reader:
            action = row.get("action", "").strip().lower()
            if action == "allow":
                total_allowed += 1
            elif action == "block":
                total_blocked += 1
                blocked_ips[row.get("IP", "")] += 1
                blocked_ports[row.get("port", "")] += 1

    if total_allowed == 0 and total_blocked == 0:
        print("No firewall log entries to summarize.")
        return

    print("\n=============== FIREWALL LOG SUMMARY ===============")
    print(f"Total allowed: {total_allowed}")
    print(f"Total blocked: {total_blocked}")
    print("Top blocked IPs:")
    for ip, count in blocked_ips.most_common(5):
        print(f"  {ip}: {count}")
    print("Top blocked ports:")
    for port, count in blocked_ports.most_common(5):
        print(f"  {port}: {count}")
    print("====================================================")


def generate_random_port():
    if random.random() < 0.9:
        return random.choice(COMMON_PORTS)
    return random.randint(1, 65535)


def backup_rules_file():
    original_data = RULES_FILE.read_bytes()
    backup_base = RULES_FILE.with_name(f"{RULES_FILE.name}.backup")
    suffix = 0

    while True:
        if suffix == 0:
            backup_path = backup_base
        else:
            backup_path = backup_base.with_name(f"{backup_base.name}.{suffix}")
        try:
            with backup_path.open("xb") as backup_file:
                backup_file.write(original_data)
            return backup_path
        except FileExistsError:
            suffix += 1


def load_rules():
    try:
        with RULES_FILE.open("r", encoding="utf-8") as file:
            firewall_rules = json.load(file)
    except FileNotFoundError:
        firewall_rules = [
            make_rule("192.168.1.1"),
            make_rule("192.168.1.4"),
            make_rule("192.168.1.9"),
            make_rule("192.168.1.13"),
            make_rule("192.168.1.16"),
            make_rule("192.168.1.19"),
            make_rule("192.168.1.25"),
            make_rule("192.168.1.0/24", "tcp", 80, "allow"),
            make_rule("192.168.1.0/24", "tcp", 443, "allow"),
        ]
        save_rules(firewall_rules)
        return firewall_rules

    if isinstance(firewall_rules, dict):
        converted_rules = []
        for original_position, (ip_range, action) in enumerate(firewall_rules.items()):
            normalized_ip = normalize_firewall_rule(ip_range)
            if normalized_ip is None or action not in ("block", "allow"):
                raise SystemExit(
                    f"{RULES_FILE.name} contains an invalid old-format firewall rule."
                )
            network = parse_rule_network(normalized_ip)
            converted_rules.append(
                (
                    network.prefixlen,
                    original_position,
                    make_rule(normalized_ip, action=action),
                )
            )

        converted_rules.sort(key=lambda entry: (entry[0], entry[1]), reverse=True)
        firewall_rules = [entry[2] for entry in converted_rules]
        backup_path = backup_rules_file()
        save_rules(firewall_rules)
        print(f"Old rules converted. Backup saved as {backup_path.name}.")
        return firewall_rules

    if not isinstance(firewall_rules, list):
        raise SystemExit(
            f"{RULES_FILE.name} must contain an ordered list of firewall rules."
        )

    normalized_rules = []
    for rule in firewall_rules:
        normalized_rule = normalize_rule(rule)
        if normalized_rule is None:
            raise SystemExit(
                f"{RULES_FILE.name} contains an invalid firewall rule."
            )
        normalized_rules.append(normalized_rule)

    return normalized_rules


def save_rules(firewall_rules):
    with RULES_FILE.open("w", encoding="utf-8") as file:
        json.dump(firewall_rules, file, indent=4)
        file.write("\n")

def list_rules(firewall_rules):
    if not firewall_rules:
        print("No firewall rules configured.", flush=True)
        return

    print("\n================ FIREWALL RULES =================", flush=True)
    print(f"Total rules: {len(firewall_rules)}", flush=True)
    for number, rule in enumerate(firewall_rules, start=1):
        print(
            f"  {number}. {rule['ip']} | {rule['protocol']} | "
            f"port {rule['port']} | {rule['action']}",
            flush=True,
        )
    print("================================================", flush=True)


def add_rule(firewall_rules):
    rule_input = input("Enter IPv4 address or CIDR range: ").strip()
    ip_range = normalize_firewall_rule(rule_input)
    if ip_range is None:
        print("Invalid rule. Enter an IPv4 address or CIDR range.")
        return

    protocol = normalize_protocol(input("Enter protocol (tcp/udp/any): "))
    if protocol is None:
        print("Invalid protocol. Use tcp, udp, or any.")
        return

    port = normalize_port(input("Enter destination port (1-65535/any): "))
    if port is None:
        print("Invalid port. Use a number from 1 to 65535, or any.")
        return

    action = input("Enter action (block/allow): ").strip().lower()
    if action not in ("block", "allow"):
        print("Invalid action. Use 'block' or 'allow'.")
        return

    try:
        position = int(input(f"Enter rule position (1-{len(firewall_rules) + 1}): "))
    except ValueError:
        print("Invalid position. Enter a rule number in the displayed range.")
        return
    if not 1 <= position <= len(firewall_rules) + 1:
        print("Invalid position. Enter a rule number in the displayed range.")
        return

    rule = make_rule(ip_range, protocol, port, action)
    firewall_rules.insert(position - 1, rule)
    save_rules(firewall_rules)
    print(f"Rule added at position {position} and saved.")


def remove_rule(firewall_rules):
    if not firewall_rules:
        print("No firewall rules to remove.")
        return

    list_rules(firewall_rules)
    try:
        number = int(input("Enter the number of the rule to remove: "))
    except ValueError:
        print("Invalid rule number.")
        return
    if not 1 <= number <= len(firewall_rules):
        print("No rule exists with that number.")
        return

    removed_rule = firewall_rules.pop(number - 1)
    save_rules(firewall_rules)
    print(f"Removed rule {number}: {removed_rule['ip']}.")


def get_packet_protocol_and_port():
    protocol = normalize_protocol(input("Enter protocol (tcp/udp): "))
    if protocol not in ("tcp", "udp"):
        print("Invalid protocol. Use tcp or udp.")
        return None

    port = normalize_port(input("Enter destination port (1-65535): "))
    if not isinstance(port, int):
        print("Invalid port. Enter a number from 1 to 65535.")
        return None

    return protocol, port


def test_ip(firewall_rules):
    ip = input("Enter IP address to test: ").strip()
    if not is_valid_ipv4(ip):
        print("Invalid IPv4 address. Please enter a valid IPv4 address.")
        return

    packet_details = get_packet_protocol_and_port()
    if packet_details is None:
        return
    protocol, port = packet_details

    action, rule_number, reason = get_firewall_decision(
        ip, protocol, port, firewall_rules
    )
    log_decision(ip, protocol, port, action, rule_number, reason)
    print(
        f"IP: {ip}, Protocol: {protocol}, Port: {port}, Action: {action}, "
        f"Rule: {rule_number}, Reason: {reason or '-'}"
    )


def run_simulation(firewall_rules):
    # Repeat the following steps 12 times.
    for _ in range(12):
        random_ip = generate_random_ip()
        protocol = random.choice(("tcp", "udp"))
        port = generate_random_port()
        action, rule_number, reason = get_firewall_decision(
            random_ip, protocol, port, firewall_rules
        )
        log_decision(random_ip, protocol, port, action, rule_number, reason)
        print(
            f"IP: {random_ip}, Protocol: {protocol}, Port: {port}, "
            f"Action: {action}, Rule: {rule_number}, Reason: {reason or '-'}"
        )


def simulate_rate_limit_burst(firewall_rules):
    ip = input("Enter source IPv4 address for the burst: ").strip()
    if not is_valid_ipv4(ip):
        print("Invalid IPv4 address. Please enter a valid IPv4 address.")
        return

    demo_rules = [make_rule(ip, "tcp", 443, "allow"), *firewall_rules]
    rate_limiter = IpRateLimiter()
    print("Sending 8 TCP requests to port 443 with a temporary, unsaved allow rule.")
    for request_number in range(1, 9):
        action, rule_number, reason = get_firewall_decision(
            ip, "tcp", 443, demo_rules, rate_limiter
        )
        log_decision(ip, "tcp", 443, action, rule_number, reason)
        print(
            f"Request {request_number}: Action: {action}, Rule: {rule_number}, "
            f"Reason: {reason or '-'}"
        )


def main():
    firewall_rules = load_rules()

    while True:
        print("\nFirewall Rule Editor")
        print("1. List rules")
        print("2. Add rule")
        print("3. Remove rule by number")
        print("4. Test IP address")
        print("5. Run traffic simulation")
        print("6. Summarize firewall log")
        print("7. Simulate rate-limit burst")
        print("8. Exit")

        choice = input("Choose an option: ").strip()

        if choice == "1":
            list_rules(firewall_rules)
        elif choice == "2":
            add_rule(firewall_rules)
        elif choice == "3":
            remove_rule(firewall_rules)
        elif choice == "4":
            test_ip(firewall_rules)
        elif choice == "5":
            run_simulation(firewall_rules)
        elif choice == "6":
            summarize_log()
        elif choice == "7":
            simulate_rate_limit_burst(firewall_rules)
        elif choice == "8":
            print("Exiting firewall rule editor.")
            break
        else:
            print("Invalid option. Choose a number from 1 to 8.")

# Run main() only when this file is executed directly.
if __name__ == "__main__":
    main()