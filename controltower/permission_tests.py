"""Tests for the human portal permission matrix. Run: python -m unittest permission_tests.py"""
import unittest
import permissions


class PermissionMatrixTests(unittest.TestCase):
    def test_employee_has_no_admin_or_audit_access(self):
        self.assertFalse(permissions.allowed("Employee", "GET", "/api/users"))
        self.assertFalse(permissions.allowed("Employee", "GET", "/api/log"))
        self.assertFalse(permissions.allowed("Employee", "POST", "/api/run"))

    def test_admin_can_manage_users_and_agents(self):
        self.assertTrue(permissions.allowed("Admin", "GET", "/api/users"))
        self.assertTrue(permissions.allowed("Admin", "POST", "/api/users"))
        self.assertTrue(permissions.allowed("Admin", "POST", "/api/run"))

    def test_hr_and_finance_do_not_get_admin_routes(self):
        for role in ("HR", "Finance"):
            self.assertFalse(permissions.allowed(role, "POST", "/api/run"))
            self.assertFalse(permissions.allowed(role, "GET", "/api/users"))

    def test_cfo_can_review_and_approve(self):
        self.assertTrue(permissions.allowed("CFO", "POST", "/api/approve"))
        self.assertTrue(permissions.allowed("CFO", "GET", "/api/jobs"))
        self.assertFalse(permissions.allowed("CFO", "POST", "/api/reset"))

    def test_auditor_is_read_only(self):
        self.assertTrue(permissions.allowed("Auditor", "GET", "/api/log"))
        self.assertTrue(permissions.allowed("Auditor", "GET", "/api/memory"))
        self.assertFalse(permissions.allowed("Auditor", "POST", "/api/approve"))

    def test_unknown_routes_and_methods_are_denied(self):
        for role in permissions.ROLES:
            self.assertFalse(permissions.allowed(role, "GET", "/api/not-real"))
            self.assertFalse(permissions.allowed(role, "DELETE", "/api/users"))


if __name__ == "__main__":
    unittest.main()
