"""Local browser demo of DepShield (same code path as the agent): python demo_server.py -> http://localhost:8080"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dotenv import load_dotenv

from depshield.chat import respond
from depshield.http_client import Http
from depshield.sandbox import from_env as sandbox_from_env

HERE = Path(__file__).parent
MAX_BODY = 20_000
MAX_SESSIONS = 200


def make_server(addr=("127.0.0.1", 8080), http=None, sandbox=None, token=None):
    http = http or Http()
    sessions: dict[str, dict] = {}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body: bytes, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if self.path != "/api/chat":
                return self._send(404, b"not found", "text/plain")
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n > MAX_BODY:
                    return self._send(413, b'{"reply":"Message too long."}', "application/json")
                data = json.loads(self.rfile.read(n) or b"{}")
                text, sid = str(data.get("text", "")), str(data.get("session", "anon"))[:64]
            except (ValueError, TypeError):
                return self._send(400, b'{"reply":"Bad request."}', "application/json")
            if len(sessions) > MAX_SESSIONS:
                sessions.clear()
            reply = respond(text, sessions.setdefault(sid, {}), http, token, 12.0, sandbox)
            self._send(200, json.dumps({"reply": reply}).encode(), "application/json")

        def log_message(self, *a):
            pass

    return ThreadingHTTPServer(addr, Handler)


if __name__ == "__main__":
    load_dotenv()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    srv = make_server(("127.0.0.1", port), sandbox=sandbox_from_env(), token=os.getenv("GITHUB_TOKEN"))
    print(f"DepShield demo on http://localhost:{port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass