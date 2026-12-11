"""Small tests for human account authentication. Run: python user_tests.py"""
import http.client
import os
import tempfile
import threading
import unittest

os.environ["CT_DB"] = os.path.join(tempfile.mkdtemp(), "users-test.db")
import core
import server
import users


class UserAuthTests(unittest.TestCase):
    def setUp(self):
        users._sessions.clear()
        users._failures.clear()
        if os.path.exists(users.DB_PATH):
            os.remove(users.DB_PATH)
        users.setup()

    def test_user_creation_and_login(self):
        users.create_user("alice", "Alice Example", "Employee", "strong-pass-123")
        token, error = users.authenticate("alice", "strong-pass-123")
        self.assertIsNone(error)
        self.assertEqual(users.get_session(token)["role"], "Employee")

    def test_wrong_password_fails(self):
        users.create_user("alice", "Alice Example", "Employee", "strong-pass-123")
        token, error = users.authenticate("alice", "wrong-password")
        self.assertIsNone(token)
        self.assertIsNotNone(error)

    def test_duplicate_username_and_invalid_role(self):
        users.create_user("alice", "Alice Example", "Employee", "strong-pass-123")
        with self.assertRaises(ValueError):
            users.create_user("alice", "Another Name", "HR", "strong-pass-123")
        with self.assertRaises(ValueError):
            users.create_user("bob", "Bob Example", "Superuser", "strong-pass-123")

    def test_reset_keeps_accounts_and_sessions(self):
        core.setup()
        users.create_user("alice", "Alice Example", "Admin", "strong-pass-123")
        token, _ = users.authenticate("alice", "strong-pass-123")
        core.reset_db()
        self.assertEqual(users.get_session(token)["role"], "Admin")
        self.assertEqual(core.verify_chain(), (True, None))

    def test_role_name_ignores_capitals(self):
        users.create_user("carol", "Carol Example", "cfo", "strong-pass-123")
        token, _ = users.authenticate("carol", "strong-pass-123")
        self.assertEqual(users.get_session(token)["role"], "CFO")

    def test_server_refuses_bad_requests_and_records_sign_ins(self):
        core.setup()
        server_ = server.Server(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=server_.serve_forever, daemon=True).start()
        try:
            def post(body, length):
                con = http.client.HTTPConnection("127.0.0.1", server_.server_port, timeout=10)
                con.putrequest("POST", "/api/login")
                con.putheader("Content-Type", "application/json")
                con.putheader("Content-Length", str(length))
                con.endheaders(body)
                status = con.getresponse().status
                con.close()
                return status

            self.assertEqual(post(None, -1), 413)
            self.assertEqual(post(b"[1]", 3), 400)
            body = b'{"username": "nobody", "password": "wrong-pass"}'
            self.assertEqual(post(body, len(body)), 401)
            self.assertIn("user:nobody", [e["agent_id"] for e in core.get_log()])
        finally:
            server_.shutdown()
            server_.server_close()

    def test_logout(self):
        users.create_user("alice", "Alice Example", "Auditor", "strong-pass-123")
        token, _ = users.authenticate("alice", "strong-pass-123")
        users.logout(token)
        self.assertIsNone(users.get_session(token))


if __name__ == "__main__":
    unittest.main()
