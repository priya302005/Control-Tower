"""
server.py - serves the HTML dashboard and a small JSON API.
Uses only the Python standard library (no pip install needed).

Run:   python server.py        then open http://127.0.0.1:8000
"""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env():
    """Reads KEY=value lines from a .env file beside this script. Real environment variables win."""
    path = os.path.join(HERE, ".env")
    if not os.path.exists(path):
        return
    # utf-8-sig: Windows editors often add an invisible mark at the start of the file.
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_env()  # must run before the imports below, which read these settings

import agents  # noqa: E402
import core    # noqa: E402
import llm     # noqa: E402
import users   # noqa: E402

LOCK = threading.Lock()  # one write at a time keeps SQLite simple and safe
PORT = int(os.environ.get("PORT", "8000"))


def workflows():
    return [{"id": k, "title": v["title"], "agent": v["agent"], "params": v["params"]}
            for k, v in agents.WORKFLOWS.items()]


class Server(ThreadingHTTPServer):
    # On Windows, address reuse lets a second server share the port, and an old
    # server can keep answering. Refuse to start instead.
    allow_reuse_address = os.name != "nt"


class Handler(BaseHTTPRequestHandler):
    timeout = 30          # drop connections that stop sending
    def _send(self, code, payload, ctype="application/json", headers=None):
        if isinstance(payload, bytes):
            body = payload
        else:
            body = json.dumps(payload, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass  # keep the terminal quiet

    def _local_host(self):
        # Blocks other websites from reaching this local server through DNS tricks.
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def _current_user(self):
        token = ""
        for part in self.headers.get("Cookie", "").split(";"):
            key, sep, value = part.strip().partition("=")
            if key == "ct_session":
                token = value
                break
        return users.get_session(token)

    def _require_roles(self, allowed=None):
        user = self._current_user()
        if not user:
            self._send(401, {"error": "Please sign in."})
            return None
        if allowed and user["role"] not in allowed:
            self._send(403, {"error": "Your role does not have permission for this action."})
            return None
        return user

    def do_GET(self):
        if not self._local_host():
            return self._send(403, {"error": "forbidden host"})
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/login":
            with open(os.path.join(HERE, "login.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if url.path in ("/", "/index.html"):
            if not self._current_user():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if url.path == "/api/me":
            user = self._current_user()
            return self._send(200, user) if user else self._send(401, {"error": "Please sign in."})
        allowed = {
            "/api/agents": ("Admin", "Auditor"),
            "/api/workflows": ("Admin",),
            "/api/ai": ("Admin",),
            "/api/tools": ("Admin",),
            "/api/jobs": ("Admin", "CFO", "Auditor"),
            "/api/log": ("Admin", "Auditor"),
            "/api/memory": ("Admin", "Auditor"),
            "/api/integrity": ("Admin", "Auditor", "CFO"),
        }
        if url.path in allowed and not self._require_roles(allowed[url.path]):
            return
        try:
            if url.path == "/api/agents":
                return self._send(200, core.list_agents())
            if url.path == "/api/workflows":
                return self._send(200, workflows())
            if url.path == "/api/ai":
                return self._send(200, llm.info())
            if url.path == "/api/tools":
                return self._send(200, list(core.TOOLS))
            if url.path == "/api/jobs":
                return self._send(200, core.list_jobs(q.get("state", [None])[0]))
            if url.path == "/api/log":
                jid = q.get("job_id", [None])[0]
                return self._send(200, core.get_log(int(jid) if jid else None))
            if url.path == "/api/memory":
                return self._send(200, core.list_memory())
            if url.path == "/api/integrity":
                ok, bad = core.verify_chain()
                return self._send(200, {"ok": ok, "bad_row": bad})
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(500, {"error": str(e)})

    def do_POST(self):
        # Requiring JSON stops other websites from submitting forms to this server.
        if not self._local_host() or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._send(403, {"error": "forbidden"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            # Always read the whole request first: refusing with unread data can drop
            # the connection before the browser sees the error message.
            if not 0 <= n <= 64_000:
                return self._send(413, {"error": "Request is too large or malformed"})
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("Send a JSON object")
            path = urlparse(self.path).path
            if path == "/api/login":
                token, error = users.authenticate(body.get("username", ""), body.get("password", ""))
                name = "user:" + str(body.get("username", ""))[:80]
                core.append_log(None, name, "sign-in", {}, "DENY" if error else "ALLOW", error or "Signed in")
                if error:
                    return self._send(401, {"error": error})
                return self._send(200, {"ok": True}, headers={
                    "Set-Cookie": f"ct_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={users.SESSION_SECONDS}"
                })
            if path == "/api/logout":
                token = next((p.strip().split("=", 1)[1] for p in self.headers.get("Cookie", "").split(";")
                              if p.strip().startswith("ct_session=")), "")
                users.logout(token)
                return self._send(200, {"ok": True}, headers={
                    "Set-Cookie": "ct_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                })
            roles = {
                "/api/run": ("Admin",),
                "/api/ask": ("Admin",),
                "/api/call": ("Admin",),
                "/api/approve": ("CFO",),
                "/api/reject": ("CFO",),
                "/api/reset": ("Admin",),
            }
            user = None
            if path in roles:
                user = self._require_roles(roles[path])
                if not user:
                    return
            if path.startswith("/api/") and path not in ("/api/login", "/api/logout") and path not in roles:
                if not self._require_roles():
                    return
            by = user["username"] if user else ""
            with LOCK:
                if path in ("/api/run", "/api/ask", "/api/call"):
                    core.append_log(None, "user:" + by, path[5:], {}, "ALLOW", "Requested from the dashboard")
                if path == "/api/run":
                    return self._send(200, agents.start_job(body["task"], body.get("params")))
                if path == "/api/ask":
                    return self._send(200, agents.start_ai_job(body["agent_id"], body["request"]))
                if path == "/api/approve":
                    return self._send(200, agents.approve_job(int(body["job_id"]), body.get("approver", ""),
                                                             body.get("password", ""), by))
                if path == "/api/reject":
                    return self._send(200, agents.reject_job(int(body["job_id"]), body.get("approver", ""),
                                                             body.get("password", ""), by))
                if path == "/api/call":
                    return self._send(200, agents.direct_call(body["agent_id"], body["tool"], body.get("args", {})))
                if path == "/api/reset":
                    agents.reset(body.get("approver", ""), body.get("password", ""))
                    return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        except (KeyError, ValueError) as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(500, {"error": str(e)})


if __name__ == "__main__":
    core.setup()
    users.setup()
    if not users.count():
        print("No accounts yet. Stop the server and run:  python create_user.py")
    agents.start_worker()
    try:
        server = Server(("127.0.0.1", PORT), Handler)
    except OSError:
        raise SystemExit(f"Port {PORT} is already in use. Stop the other server first.")
    print(f"Control Tower dashboard: http://127.0.0.1:{PORT}   (Ctrl+C to stop)")
    server.serve_forever()