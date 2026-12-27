import random  # Used to generate random IP addresses and numbers.


def generate_random_ip():
    # Build an IP address using a random number for the last section.
    return f"192.168.1.{random.randint(0,20)}"

def check_firewall_rules(ip, rules):
    # Compare the IP with every firewall rule.
    for rule_ip, action in rules.items():
        if ip == rule_ip:
            # Return the action immediately when a matching rule is found.
            return action
    # If no rule matches, allow the IP by default.
    return "allow"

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
    ip = input("Enter IP address: ").strip()
    if not ip:
        print("IP address cannot be empty.")
        return

    action = input("Enter action (block/allow): ").strip().lower()
    if action not in ("block", "allow"):
        print("Invalid action. Use 'block' or 'allow'.")
        return

    firewall_rules[ip] = action
    print(f"Rule added: {ip} -> {action}")


def remove_rule(firewall_rules):
    ip = input("Enter IP address to remove: ").strip()
    if ip in firewall_rules:
        del firewall_rules[ip]
        print(f"Rule removed: {ip}")
    else:
        print(f"No rule found for {ip}.")


def test_ip(firewall_rules):
    ip = input("Enter IP address to test: ").strip()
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
    # Store IP addresses and their firewall actions.
    firewall_rules = {
        "192.168.1.1": "block",
        "192.168.1.4": "block",
        "192.168.1.9": "block",
        "192.168.1.25": "block",
        "192.168.1.13": "block",
        "192.168.1.16": "block",
        "192.168.1.19": "block",
    }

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