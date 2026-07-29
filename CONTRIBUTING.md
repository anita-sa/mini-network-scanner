# Contributing

Thanks for contributing.

## Development setup

```bash
python -m pip install -e ".[dev]"
```

Before opening a pull request:

```bash
ruff check .
pytest -q
```

Keep changes focused, documented, and compatible with Python 3.10+.

Do not add real IP addresses, MAC addresses, credentials, scan logs, or other
private network information to commits.
