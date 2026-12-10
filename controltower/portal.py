"""Small role-aware employee request workflow stored in the existing Control Tower SQLite DB."""
import json
import sqlite3
import users


def setup():
    with sqlite3.connect(users.DB_PATH, timeout=10) as con:
        con.execute("""CREATE TABLE IF NOT EXISTS portal_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            display_name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('leave','expense')),
            details TEXT NOT NULL,
            amount REAL,
            status TEXT NOT NULL,
            reviewed_by TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")


def create_request(user, kind, details, amount=None):
    if kind not in ("leave", "expense"):
        raise ValueError("Request type must be leave or expense.")
    details = str(details).strip()
    if not details or len(details) > 2000:
        raise ValueError("Add request details (up to 2,000 characters).")
    if kind == "expense":
        try:
            amount = float(amount)
        except (TypeError, ValueError):
            raise ValueError("Enter a valid expense amount.") from None
        if amount <= 0 or amount > 100000000:
            raise ValueError("Expense amount must be positive and within the allowed limit.")
        status = "pending_cfo"
    else:
        amount = None
        status = "pending_hr"
    setup()
    with sqlite3.connect(users.DB_PATH, timeout=10) as con:
        cur = con.execute(
            "INSERT INTO portal_requests(username,display_name,kind,details,amount,status) VALUES(?,?,?,?,?,?)",
            (user["username"], user["display_name"], kind, details, amount, status))
        return {"id": cur.lastrowid, "status": status}


def list_requests(user):
    setup()
    role = user["role"]
    if role == "Employee":
        where, args = "WHERE username=?", (user["username"],)
    elif role == "HR":
        where, args = "WHERE kind='leave'", ()
    elif role == "Finance":
        where, args = "WHERE kind='expense'", ()
    elif role in ("Admin", "CFO"):
        where, args = "", ()
    else:
        return []
    with sqlite3.connect(users.DB_PATH, timeout=10) as con:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(
            "SELECT * FROM portal_requests " + where + " ORDER BY id DESC", args).fetchall()]


def review_request(user, request_id, decision):
    role = user["role"]
    if decision not in ("approve", "reject", "process"):
        raise ValueError("Unknown decision.")
    setup()
    with sqlite3.connect(users.DB_PATH, timeout=10) as con:
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM portal_requests WHERE id=?", (int(request_id),)).fetchone()
        if not row:
            raise ValueError("Request not found.")
        kind, status = row["kind"], row["status"]
        if kind == "leave" and role == "HR" and status == "pending_hr" and decision in ("approve", "reject"):
            new_status = "approved" if decision == "approve" else "rejected"
        elif kind == "expense" and role == "CFO" and status == "pending_cfo" and decision in ("approve", "reject"):
            new_status = "approved" if decision == "approve" else "rejected"
        elif kind == "expense" and role == "Finance" and status == "approved" and decision == "process":
            new_status = "processed"
        else:
            raise PermissionError("Your role cannot perform this action on this request.")
        con.execute("UPDATE portal_requests SET status=?, reviewed_by=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (new_status, user["username"], int(request_id)))
        return {"id": int(request_id), "status": new_status}
