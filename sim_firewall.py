import ipaddress
import json
import random  # Used to generate random IP addresses and numbers.
from pathlib import Path


RULES_FILE = Path(__file__).with_name("firewall_rules.json")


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


def check_firewall_rules(ip, rules):
    address = ipaddress.IPv4Address(ip)
    best_prefix_length = -1
    best_action = "allow"

    for rule_ip, action in rules.items():
        network = parse_rule_network(rule_ip)
        if address in network and network.prefixlen >= best_prefix_length:
            best_prefix_length = network.prefixlen
            best_action = action

    return best_action


def load_rules():
    try:
        with RULES_FILE.open("r", encoding="utf-8") as file:
            firewall_rules = json.load(file)
    except FileNotFoundError:
        firewall_rules = {
            "192.168.1.1": "block",
            "192.168.1.4": "block",
            "192.168.1.9": "block",
            "192.168.1.13": "block",
            "192.168.1.16": "block",
            "192.168.1.19": "block",
            "192.168.1.25": "block",
        }
        save_rules(firewall_rules)
        return firewall_rules

    if not isinstance(firewall_rules, dict):
        raise SystemExit(
            f"{RULES_FILE.name} must contain IPv4 rules mapped to 'block' or 'allow'."
        )

    normalized_rules = {}
    for rule, action in firewall_rules.items():
        normalized_rule = normalize_firewall_rule(rule)
        if normalized_rule is None or action not in ("block", "allow"):
            raise SystemExit(
                f"{RULES_FILE.name} must contain IPv4 rules mapped to 'block' or 'allow'."
            )
        normalized_rules[normalized_rule] = action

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
    for ip, action in firewall_rules.items():
        print(f"  {ip}: {action}", flush=True)
    print("================================================", flush=True)


def add_rule(firewall_rules):
    rule_input = input("Enter IPv4 address or CIDR range: ").strip()
    rule = normalize_firewall_rule(rule_input)
    if rule is None:
        print("Invalid rule. Enter an IPv4 address or CIDR range.")
        return

    action = input("Enter action (block/allow): ").strip().lower()
    if action not in ("block", "allow"):
        print("Invalid action. Use 'block' or 'allow'.")
        return

    firewall_rules[rule] = action
    save_rules(firewall_rules)
    print(f"Rule added and saved: {rule} -> {action}")


def remove_rule(firewall_rules):
    rule_input = input("Enter IPv4 address or CIDR range to remove: ").strip()
    rule = normalize_firewall_rule(rule_input)
    if rule is None:
        print("Invalid rule. Enter an IPv4 address or CIDR range.")
        return

    if rule in firewall_rules:
        del firewall_rules[rule]
        save_rules(firewall_rules)
        print(f"Rule removed and saved: {rule}")
    else:
        print(f"No rule found for {rule}.")


def test_ip(firewall_rules):
    ip = input("Enter IP address to test: ").strip()
    if not is_valid_ipv4(ip):
        print("Invalid IPv4 address. Please enter a valid IPv4 address.")
        return

    action = check_firewall_rules(ip, firewall_rules)
    print(f"IP: {ip}, Action: {action}")


def run_simulation(firewall_rules):
    # Repeat the following steps 12 times.
    for _ in range(12):
        random_ip = generate_random_ip()
        action = check_firewall_rules(random_ip, firewall_rules)
        random_number = random.randint(10, 9999)
        print(f"IP: {random_ip}, Action: {action}, Random Number: {random_number}")


def main():
    firewall_rules = load_rules()

    while True:
        print("\nFirewall Rule Editor")
        print("1. List rules")
        print("2. Add rule")
        print("3. Remove rule")
        print("4. Test IP address")
        print("5. Run traffic simulation")
        print("6. Exit")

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
            print("Exiting firewall rule editor.")
            break
        else:
            print("Invalid option. Choose a number from 1 to 6.")

# Run main() only when this file is executed directly.
if __name__ == "__main__":
    main()