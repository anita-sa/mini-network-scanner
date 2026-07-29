# Mini Network Scanner

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![CI](https://github.com/anita_sa/mini-network-scanner/actions/workflows/ci.yml/badge.svg)

A lightweight Python network discovery and common TCP port scanner for
**authorized defensive security testing**.

## What it does

1. Discovers active hosts on a local IPv4 network using ARP.
2. Resolves hostnames when possible.
3. Checks a configurable list of common TCP ports concurrently.
4. Optionally performs minimal service banner grabbing.
5. Exports results as JSON or CSV.

## Why this project?

This project is intentionally small and readable. It is useful for learning:

- Python networking
- ARP and TCP fundamentals
- concurrent programming
- socket error handling
- CLI design
- structured JSON/CSV reporting
- automated testing and GitHub Actions

## Installation

Python 3.10+ is recommended.

```bash
git clone https://github.com/anita_sa/mini-network-scanner.git
cd mini-network-scanner

python -m venv .venv
```

Activate the environment:

### Windows PowerShell

```powershell
.venv\Scripts\Activate.ps1
```

### Linux/macOS

```bash
source .venv/bin/activate
```

Install:

```bash
python -m pip install -e ".[dev]"
```

## Usage

For predictable behavior, specify the network explicitly:

```bash
network-scanner --network 192.168.1.0/24
```

Or:

```bash
python -m network_scanner --network 192.168.1.0/24
```

Selected ports:

```bash
network-scanner -n 192.168.1.0/24 --ports 22,80,443,8080
```

JSON:

```bash
network-scanner -n 192.168.1.0/24 -o scan_results.json
```

CSV:

```bash
network-scanner -n 192.168.1.0/24 --csv scan_results.csv
```

Without banner grabbing:

```bash
network-scanner -n 192.168.1.0/24 --no-banner
```

Verbose logging:

```bash
network-scanner -n 192.168.1.0/24 -v
```

## Privileges

ARP discovery normally requires elevated privileges.

**Windows:** run PowerShell/CMD as Administrator.

**Linux/macOS:**

```bash
sudo network-scanner -n 192.168.1.0/24
```

## Example output

```text
=== MINI NETWORK SCANNER ===
Network: 192.168.1.0/24
Discovering hosts...

192.168.1.1 | xx:xx:xx:xx:xx:xx | router.local
     22/tcp  ssh        | SSH-2.0-...
     80/tcp  http       | HTTP/1.1 200 OK

Completed: 1 host(s), 1.42s
```

## Project structure

```text
mini-network-scanner/
├── .github/
│   └── workflows/
│       └── ci.yml
├── src/
│   └── network_scanner/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       └── scanner.py
├── tests/
│   └── test_scanner.py
├── .gitignore
├── LICENSE
├── README.md
├── pyproject.toml
├── requirements.txt
└── requirements-dev.txt
```

## Development

Run tests:

```bash
pytest -q
```

Run linting:

```bash
ruff check .
```

The GitHub Actions workflow runs both automatically for pushes and pull requests.

## Security and responsible use

Only scan systems and networks that you own or have explicit permission to
test.

This project is intended for education, network inventory, troubleshooting,
and authorized defensive security work. It does not attempt to exploit
vulnerabilities, bypass authentication, or evade security controls.

## Roadmap

- [x] ARP host discovery
- [x] Concurrent TCP scanning
- [x] Banner grabbing
- [x] JSON/CSV export
- [x] CLI package structure
- [x] Unit tests
- [x] GitHub Actions CI
- [ ] Rich security findings/reporting
- [ ] Configurable service signatures
- [ ] HTML report
- [ ] Optional scan profiles

## Contact

For questions, issues, or contributions:
- Open an issue on GitHub
- Email: anitasadeghiii12@gmail.com
---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
