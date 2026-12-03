"""Enables `python -m reconkit ...` from within tools/recon/."""
import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
