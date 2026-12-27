# Python Firewall Simulator

A lightweight command-line firewall simulation written in Python. The project generates random IP addresses and checks them against a predefined set of blocked addresses. It demonstrates basic firewall rule matching, default allow behavior, and random traffic generation in a simple command-line application.

## Features

- Interactive rule editor
- Add, remove, list, and test firewall rules
- Simulate traffic against 12 randomly generated IP addresses
- Default allow behavior for unmatched IP addresses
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
3. Remove rule
4. Test IP address
5. Run traffic simulation
6. Exit
```

### Example

```text
Choose an option: 2
Enter IP address: 192.168.1.50
Enter action (block/allow): block
Rule added: 192.168.1.50 -> block

Choose an option: 4
Enter IP address to test: 192.168.1.50
IP: 192.168.1.50, Action: block
```

To view all configured rules, enter `1`:

```text
================ FIREWALL RULES =================
Total rules: 7
  192.168.1.1: block
  192.168.1.4: block
  192.168.1.9: block
================================================
```

## How It Works

1. The program creates random IP addresses in the `192.168.1.0/24` range.
2. `check_firewall_rules()` compares each address with the configured rules.
3. A matching rule returns `block` or `allow`.
4. An unmatched address is allowed by default.

## Project Structure

```text
.
├── sim_firewall.py
├── README.md
└── .gitignore
```

## Limitations

- This is an educational simulation, not an operating-system or network firewall.
- Rules are stored in memory and reset when the program exits.
- The random address generator uses a maximum host value of 20 and does not validate user-entered IP addresses.
- No protocol, port, priority, or CIDR rule support is currently implemented.

## Future Improvements

- Save rules to JSON or CSV
- Validate IP addresses and support CIDR ranges
- Add protocol and port matching
- Add rule priorities and logging
- Add automated tests
- Create a graphical or web-based dashboard

## License

This project is intended for educational use. Add a license file if you plan to distribute or reuse the project publicly.
