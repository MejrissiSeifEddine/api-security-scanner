"""A tiny notes API used as a scan target.

    python -m demo.app                 deliberately vulnerable version
    python -m demo.app --fixed         same API with the flaws corrected

It keeps everything in memory, listens on 127.0.0.1 only, and must never be
deployed anywhere. Every flaw is marked with a "VULN" comment next to the
corrected code path, so the two versions can be compared line by line.
"""
import argparse
import secrets
import time
import traceback

import jwt
from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

# Demo accounts. The passwords are public on purpose: this is a local test target.
DEMO_USERS = {"alice": "alice-demo-password", "bob": "bob-demo-password"}
MAX_FAILED_LOGINS = 5
WINDOW_SECONDS = 60


def create_app(vulnerable: bool = True) -> Flask:
    app = Flask(__name__)
    signing_key = secrets.token_hex(32)          # new random key at every start
    users = {}
    for index, (name, password) in enumerate(DEMO_USERS.items(), start=1):
        users[index] = {"id": index, "username": name, "role": "user", "display_name": name.title(),
                        "password_hash": generate_password_hash(password), "internal_note": "demo account"}
    notes = {1: {"id": 1, "owner_id": 1, "text": "Alice's private note"},
             2: {"id": 2, "owner_id": 2, "text": "Bob's private note"}}
    failed_logins = {}                           # username -> list of timestamps

    def public_user(user: dict) -> dict:
        if vulnerable:
            return dict(user)                    # VULN: returns the stored object, hash included
        return {key: user[key] for key in ("id", "username", "role", "display_name")}

    def current_user():
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header[len("Bearer "):]
        try:
            if vulnerable:
                # VULN: the signature is never checked, so anyone can forge a token.
                claims = jwt.decode(token, options={"verify_signature": False})
            else:
                claims = jwt.decode(token, signing_key, algorithms=["HS256"])
            return users.get(int(claims.get("sub", 0)))
        except (jwt.PyJWTError, ValueError, TypeError):
            return None

    def login_required(handler):
        def wrapper(*args, **kwargs):
            g.user = current_user()
            if g.user is None:
                return jsonify(error="authentication required"), 401
            return handler(*args, **kwargs)
        wrapper.__name__ = handler.__name__
        return wrapper

    @app.after_request
    def response_headers(response):
        origin = request.headers.get("Origin")
        if vulnerable:
            if origin:                           # VULN: trusts whatever website asks
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Access-Control-Allow-Credentials"] = "true"
        else:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/login")
    def login():
        body = request.get_json(silent=True) or {}
        username, password = str(body.get("username", "")), str(body.get("password", ""))
        now = time.time()
        if not vulnerable:
            recent = [t for t in failed_logins.get(username, []) if now - t < WINDOW_SECONDS]
            failed_logins[username] = recent
            if len(recent) >= MAX_FAILED_LOGINS:
                response = jsonify(error="too many attempts")
                response.headers["Retry-After"] = str(WINDOW_SECONDS)
                return response, 429
        # VULN (vulnerable mode): unlimited password guesses, nothing is counted.
        user = next((u for u in users.values() if u["username"] == username), None)
        if user is None or not check_password_hash(user["password_hash"], password):
            failed_logins.setdefault(username, []).append(now)
            return jsonify(error="invalid credentials"), 401
        token = jwt.encode({"sub": str(user["id"]), "exp": int(now) + 3600}, signing_key, algorithm="HS256")
        return jsonify(token=token)

    @app.get("/notes")
    @login_required
    def list_notes():
        return jsonify([n for n in notes.values() if n["owner_id"] == g.user["id"]])

    @app.get("/notes/<note_id>")
    @login_required
    def get_note(note_id):
        if vulnerable:
            try:
                note = notes.get(int(note_id))
            except ValueError:
                # VULN: internal error details are sent to the client.
                return jsonify(error="internal error", trace=traceback.format_exc()), 500
            if note is None:
                return jsonify(error="not found"), 404
            return jsonify(note)                 # VULN: no ownership check (BOLA / IDOR)
        if not note_id.isdigit():
            return jsonify(error="invalid id"), 400
        note = notes.get(int(note_id))
        if note is None or note["owner_id"] != g.user["id"]:
            return jsonify(error="not found"), 404
        return jsonify(note)

    @app.get("/users/me")
    @login_required
    def get_me():
        return jsonify(public_user(g.user))

    @app.patch("/users/me")
    @login_required
    def update_me():
        body = request.get_json(silent=True) or {}
        if vulnerable:
            g.user.update(body)                  # VULN: mass assignment, the client can set "role"
        elif isinstance(body.get("display_name"), str):
            g.user["display_name"] = body["display_name"][:50]
        return jsonify(public_user(g.user))

    def stats():
        return jsonify(users=len(users), notes=len(notes))

    # VULN: in vulnerable mode the admin statistics route has no authentication at all.
    app.add_url_rule("/admin/stats", "admin_stats", stats if vulnerable else login_required(stats))

    if vulnerable:
        @app.get("/debug/config")                # VULN: forgotten debug route, not in the spec
        def debug_config():
            return jsonify(debug=True, mode="vulnerable", token_lifetime_seconds=3600)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Demo scan target (local use only)")
    parser.add_argument("--fixed", action="store_true", help="run the corrected version")
    parser.add_argument("--port", type=int, default=5001)
    options = parser.parse_args()
    create_app(vulnerable=not options.fixed).run(host="127.0.0.1", port=options.port, debug=False)
