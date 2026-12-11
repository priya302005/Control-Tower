"""Create a Control Tower account. Run: python create_user.py"""
import getpass
import users

username = input("Username: ").strip()
display_name = input("Full name: ").strip()
print("Roles: " + ", ".join(users.ROLES))
role = input("Role: ").strip()
department = input("Department [General]: ").strip() or "General"
employee_id = input("Employee ID (optional, e.g. E001): ").strip()
password = getpass.getpass("Password (5+ characters): ")
confirm = getpass.getpass("Confirm password: ")
if password != confirm:
    raise SystemExit("Passwords do not match.")
try:
    users.create_user(username, display_name, role, password, department=department, employee_id=employee_id)
except ValueError as exc:
    raise SystemExit(str(exc))
print(f"Created {role} account for {username}.")
