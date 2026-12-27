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

def main():
    # Store IP addresses that should be blocked.
    firewall_rules = {
        "192.168.1.1": "block",
        "192.168.1.4": "block",
        "192.168.1.9": "block",
        "192.168.1.25": "block",
        "192.168.1.13": "block",
        "192.168.1.16": "block",
        "192.168.1.19": "block",
    }

    # Repeat the following steps 12 times.
    for _ in range(12):
        random_ip = generate_random_ip()
        action = check_firewall_rules(random_ip, firewall_rules)
        random_number = random.randint(10, 9999)
        print(f"IP: {random_ip}, Action: {action}, Random Number: {random_number}")

# Run main() only when this file is executed directly.
if __name__ == "__main__":
    main()