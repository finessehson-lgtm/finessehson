# Python Firewall Simulator

A lightweight command-line firewall simulation written in Python. Users create their own allow and block rules, which are saved in a local JSON file. The project also generates random IP addresses and demonstrates basic firewall rule matching and traffic simulation.

## Features

- Interactive rule editor
- Add, remove, list, and test firewall rules
- Use individual IPv4 addresses or CIDR ranges in firewall rules
- Choose the most specific matching rule when ranges overlap
- Keep the test-IP option limited to one IPv4 address
- Save rules between runs in a JSON file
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
Enter IPv4 address or CIDR range: 192.168.1.0/28
Enter action (block/allow): block
Rule added and saved: 192.168.1.0/28 -> block

Choose an option: 4
Enter IP address to test: 192.168.1.5
IP: 192.168.1.5, Action: block
```

Firewall rules can be a single IPv4 address, such as `192.168.1.50`, or a range, such as `192.168.1.0/28`. When several rules match the same address, the smallest, most specific range decides the action. The test-IP option still asks for one IPv4 address, not a range.

To view all configured rules, enter `1`:

```text
================ FIREWALL RULES =================
Total rules: 1
  192.168.1.50: block
================================================
```

## The Rules File

The first time you add a rule, the program creates `firewall_rules.json` next to `sim_firewall.py`. This file is like a small notebook: it keeps your rules even after you close the program. When the program starts again, it reads the notebook and puts the rules back into the editor.

For example, after adding two rules, the file looks like this:

```json
{
    "192.168.1.0/28": "block",
    "192.168.1.60": "allow"
}
```

You can use a text editor to look at the file or change its rules. Each IP address is paired with an action: `block` or `allow`. The program saves changes when you add or remove a rule. If you delete the JSON file, the next run starts with an empty rule list again.

## How It Works

1. When the program starts, it reads saved rules from `firewall_rules.json`. If that file does not exist yet, the rule list starts empty.
2. When a user adds or removes a rule, the program saves the updated list to the JSON file.
3. Before adding or removing a rule, the program checks that it is a valid IPv4 address or CIDR range. The test-IP option checks for one valid IPv4 address.
4. During a test or simulation, `check_firewall_rules()` checks whether the address belongs to each configured rule.
5. If several rules match, the one with the most specific range wins. An unmatched address is allowed by default.

## Project Structure

```text
.
├── sim_firewall.py
├── README.md
├── firewall_rules.json  (created when the first rule is saved)
└── .gitignore
```

## Limitations

- This is an educational simulation, not an operating-system or network firewall.
- The random address generator uses a maximum host value of 20.
- No protocol or port matching is currently implemented.

## Future Improvements

- Add protocol and port matching
- Add rule priorities and logging
- Add automated tests
- Create a graphical or web-based dashboard

## License

This project is intended for educational use. Add a license file if you plan to distribute or reuse the project publicly.
