"""Allow running envguard as ``python -m envguard``."""

import sys

from envguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
