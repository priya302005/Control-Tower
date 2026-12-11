"""
fixes_check.py - checks the 3 form rules directly. Run from the controltower folder:
    python fixes_check.py
Uses a throw-away database. Every line should say PASS on your fixed code.
"""
import os, sys, tempfile
T = tempfile.mkdtemp()
os.environ.update(CT_DB=T + "/c.db", CT_APPROVERS=T + "/a.json", STEP_DELAY="0")
sys.path.insert(0, os.getcwd())
import core, workflows_db as w

core.reset_db()
w.setup()
fin = {"username": "fin1", "display_name": "Fin One", "employee_id": "E9", "department": "Finance", "role": "Finance"}
hr = {"username": "hr1", "display_name": "HR One", "employee_id": "E8", "department": "HR", "role": "HR"}
emp = {"username": "emp1", "display_name": "Emp One", "employee_id": "E7", "department": "Sales", "role": "Employee"}
results = []


def check(name, refused):
    results.append(refused)
    print(("PASS " if refused else "FAIL ") + name)


def refused(fn, *a):
    try:
        fn(*a)
        return False
    except ValueError:
        return True


c = w.submit_expense(fin, w.EXPENSE_CATEGORIES[0], "Cafe", 900, "BILL-1", "team lunch")
check("1a. Finance cannot settle their own expense claim", refused(w.finance_process_expense, fin, c["id"], "process"))
l = w.submit_leave(hr, w.LEAVE_TYPES[0], "2027-01-05", "2027-01-06", "rest")
check("1b. HR cannot approve their own leave request", refused(w.decide_leave, hr, l["id"], "approved"))
check("2.  44-day leave is refused against a 24-day allowance",
      refused(w.submit_leave, emp, w.LEAVE_TYPES[0], "2027-02-01", "2027-03-15", "long trip"))
w.submit_expense(emp, w.EXPENSE_CATEGORIES[0], "Hotel X", 5000, "BILL-77", "stay")
check("3.  the same bill cannot be claimed twice",
      refused(w.submit_expense, emp, w.EXPENSE_CATEGORIES[0], "Hotel X", 5000, "BILL-77", "stay again"))
print(f"\n{sum(results)} of {len(results)} passed")
sys.exit(0 if all(results) else 1)