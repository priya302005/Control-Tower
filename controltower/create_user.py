"""Create a Control Tower account. Run: python create_user.py"""
import getpass
import users

username = input("Username: ").strip()
display_name = input("Full name: ").strip()
print("Roles: " + ", ".join(users.ROLES))
role = input("Role: ").strip()
password = getpass.getpass("Password (8+ characters): ")
confirm = getpass.getpass("Confirm password: ")
if password != confirm:
    raise SystemExit("Passwords do not match.")
try:
    users.create_user(username, display_name, role, password)
except ValueError as exc:
    raise SystemExit(str(exc))
print(f"Created {role} account for {username}.")
