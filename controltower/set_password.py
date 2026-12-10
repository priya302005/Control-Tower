"""Run:  python set_password.py CFO      (the password is typed hidden)"""
import getpass
import sys

import auth

name = " ".join(sys.argv[1:]) or "CFO"
first = getpass.getpass(f"New password for {name}: ")
if first != getpass.getpass("Type it again: "):
    sys.exit("The two passwords did not match. Nothing was changed.")
try:
    auth.set_password(name, first)
except ValueError as e:
    sys.exit(str(e))
print(f"Password saved for {name}.")
