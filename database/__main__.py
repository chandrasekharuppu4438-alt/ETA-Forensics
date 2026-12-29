"""Package CLI entry point for ETA-Forensics database utilities.

Usage:
    python3 -m database --init
    python3 -m database --status-json
"""

from database.db import _cli

if __name__ == "__main__":
    _cli()
