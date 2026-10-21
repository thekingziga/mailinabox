#!/usr/bin/env python3
# This script has moved to management/cli.py
import os, sys

if __name__ == "__main__":
	cli_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "management", "cli.py")
	os.execv(sys.executable, [sys.executable, cli_path] + sys.argv[1:])
