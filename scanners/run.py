"""Start one scanner: python -m scanners.run s1 (or set SCANNER=s1)"""
import os
import sys

from scanner_kit import serve
from scanners import ADAPTERS, PORTS


def main():
    sid = sys.argv[1] if len(sys.argv) == 2 else os.environ.get("SCANNER")
    if len(sys.argv) > 2 or sid not in ADAPTERS:
        sys.exit(f"usage: python -m scanners.run {{{','.join(ADAPTERS)}}}, or set SCANNER")
    os.environ.setdefault("PORT", str(PORTS[sid]))
    serve(ADAPTERS[sid]())


if __name__ == "__main__":
    main()
