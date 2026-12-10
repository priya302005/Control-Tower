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

import agents
import core
import llm

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = threading.Lock()  # one write at a time keeps SQLite simple and safe
PORT = int(os.environ.get("PORT", "8000"))


def workflows():
    return [{"id": k, "title": v["title"], "agent": v["agent"], "params": v["params"]}
            for k, v in agents.WORKFLOWS.items()]


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload, ctype="application/json"):
        if isinstance(payload, bytes):
            body = payload
        else:
            body = json.dumps(payload, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass  # keep the terminal quiet

    def _local_host(self):
        # Blocks other websites from reaching this local server through DNS tricks.
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self._local_host():
            return self._send(403, {"error": "forbidden host"})
        url = urlparse(self.path)
        q = parse_qs(url.query)
        try:
            if url.path in ("/", "/index.html"):
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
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
        except Exception as e:  # never crash the server on a bad request
            return self._send(500, {"error": str(e)})

    def do_POST(self):
        # Requiring JSON stops other websites from submitting forms to this server.
        if not self._local_host() or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._send(403, {"error": "forbidden"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            path = urlparse(self.path).path
            with LOCK:
                if path == "/api/run":
                    return self._send(200, agents.start_job(body["task"], body.get("params")))
                if path == "/api/ask":
                    return self._send(200, agents.start_ai_job(body["agent_id"], body["request"]))
                if path == "/api/approve":
                    return self._send(200, agents.approve_job(int(body["job_id"]), body.get("approver", ""),
                                                             body.get("password", "")))
                if path == "/api/reject":
                    return self._send(200, agents.reject_job(int(body["job_id"]), body.get("approver", ""),
                                                             body.get("password", "")))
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


def load_env():
    """Reads KEY=value lines from a .env file beside this script. Real environment variables win."""
    path = os.path.join(HERE, ".env")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


if __name__ == "__main__":
    load_env()
    core.setup()
    agents.start_worker()
    print(f"Control Tower dashboard: http://127.0.0.1:{PORT}   (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()