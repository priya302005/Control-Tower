"""Central role-based access rules for the human Control Tower portal.

Unknown routes are denied by default. Agent/tool scopes remain enforced separately
inside core.checkpoint; these rules govern human users accessing the HTTP API.
"""
ROLES = ("Admin", "Employee", "HR", "Finance", "CFO", "Auditor")

GET_PERMISSIONS = {
    "/api/capabilities": ROLES,
    "/api/users": ("Admin",),
    "/api/agents": ("Admin", "Auditor"),
    "/api/workflows": ("Admin",),
    "/api/ai": ("Admin",),
    "/api/tools": ("Admin",),
    "/api/jobs": ("Admin", "CFO", "Auditor"),
    "/api/log": ("Admin", "Auditor"),
    "/api/memory": ("Admin", "Auditor"),
    "/api/integrity": ("Admin", "CFO", "Auditor"),
}

POST_PERMISSIONS = {
    "/api/users": ("Admin",),
    "/api/run": ("Admin",),
    "/api/ask": ("Admin",),
    "/api/call": ("Admin",),
    "/api/approve": ("CFO",),
    "/api/reject": ("CFO",),
    "/api/reset": ("Admin",),
}


def allowed(role, method, path):
    """Return True only when an explicitly listed role may use this API route."""
    rules = GET_PERMISSIONS if method == "GET" else POST_PERMISSIONS if method == "POST" else {}
    return role in rules.get(path, ())
