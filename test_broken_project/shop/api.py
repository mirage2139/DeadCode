"""Local JSON demo API; single-threaded, ephemeral, loopback only."""
import asyncio
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from .service import CATALOG

class API:
    def __init__(self, shop):
        self.shop = shop
        self.sessions = {}

    def dispatch(self, method, path, body, token=""):
        if method == "GET" and path == "/catalog":
            return 200, CATALOG
        if method == "POST" and path == "/register":
            user = self.shop.accounts.register(body["name"], body["password"])
            return 201, {"name": user.name}
        if method == "POST" and path == "/login":
            actor = self.shop.accounts.login(body["name"], body["password"])
            session = secrets.token_urlsafe(24)
            self.sessions[session] = actor
            return 200, {"token": session}
        actor = self.sessions.get(token)
        if actor is None:
            return 401, {"error": "Login required"}
        if method == "POST" and path == "/logout":
            del self.sessions[token]
            return 200, {"status": "logged out"}
        if method == "GET" and path == "/orders":
            return 200, {"orders": self.shop.orders(actor)}
        if method == "POST" and path == "/orders":
            order_id = self.shop.order(actor.name, body["product"], int(body["quantity"]))
            return 201, {"id": order_id}
        if method == "POST" and path == "/pay":
            return 200, {"status": asyncio.run(self.shop.pay(actor, int(body["id"])))}
        if method == "POST" and path == "/cancel":
            self.shop.cancel(actor, int(body["id"]))
            return 200, {"status": "cancelled"}
        if method == "GET" and path == "/admin":
            return 200, {"users": self.shop.accounts.list_users(actor), "totals": self.shop.totals()}
        return 404, {"error": "Unknown route"}

def serve(shop):
    api = API(shop)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.handle_json()

        def do_POST(self):
            self.handle_json()

        def handle_json(self):
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 <= size <= 8192:
                    raise ValueError("Invalid body length")
                body = json.loads(self.rfile.read(size)) if size else {}
                if not isinstance(body, dict):
                    raise ValueError("JSON object required")
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                status, result = api.dispatch(self.command, self.path, body, token)
            except PermissionError as exc:
                status, result = 403, {"error": str(exc)}
            except (ValueError, TypeError, KeyError, AttributeError):
                status, result = 400, {"error": "Invalid request"}
            data = json.dumps(result).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", 8765), Handler) as server:
        print("Demo API: http://127.0.0.1:8765/catalog (Ctrl+C to stop)")
        server.serve_forever()
