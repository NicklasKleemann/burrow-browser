"""End-to-end check of remote mode: DCR -> authorize -> passphrase login -> token -> MCP call -> refresh.

Run: .venv/bin/python tests/oauth_test.py   (starts its own server on a spare port, temp state file)
"""

import base64
import hashlib
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
PY = sys.executable


def main():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    tmp = tempfile.mkdtemp()
    env = {**os.environ, "BURROW_BROWSER_STATE": f"{tmp}/oauth.json", "BURROW_BROWSER_PUBLIC_URL": base,
           "BURROW_BROWSER_PORT": str(port)}
    pw = subprocess.check_output([PY, "oauth.py", "new-passphrase"], cwd=ROOT, env=env, text=True).strip()
    assert oct(os.stat(f"{tmp}/oauth.json").st_mode & 0o777) == "0o600"
    srv = subprocess.Popen([PY, "server.py"], cwd=ROOT, env=env)
    try:
        c = httpx.Client(base_url=base, timeout=10)
        for _ in range(100):
            try:
                c.get("/.well-known/oauth-authorization-server"); break
            except httpx.ConnectError:
                time.sleep(0.1)
        # unauthenticated MCP call is refused and points at resource metadata
        r = c.post("/mcp", json={})
        assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"], r
        assert c.get("/.well-known/oauth-protected-resource/mcp").status_code == 200
        meta = c.get("/.well-known/oauth-authorization-server").json()
        cb = "https://claude.ai/api/mcp/auth_callback"
        # passphrase changed while the server runs must win (regression: server used to write its stale hash back)
        old_pw, pw = pw, subprocess.check_output([PY, "oauth.py", "new-passphrase"], cwd=ROOT, env=env, text=True).strip()
        reg = c.post(meta["registration_endpoint"], json={"redirect_uris": [cb], "client_name": "Claude",
                     "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
                     "response_types": ["code"]}).json()
        evil = c.post(meta["registration_endpoint"], json={"redirect_uris": ["https://evil.example/cb"],
                      "token_endpoint_auth_method": "none"})
        assert evil.status_code == 400 and evil.json()["error"] == "invalid_redirect_uri", evil.text
        other_path = c.post(meta["registration_endpoint"], json={"redirect_uris": ["https://claude.ai/some/other/page"],
                            "token_endpoint_auth_method": "none"})
        assert other_path.status_code == 400, other_path.text
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        r = c.get(meta["authorization_endpoint"], params={"response_type": "code", "client_id": reg["client_id"],
                  "redirect_uri": cb, "code_challenge": challenge, "code_challenge_method": "S256", "state": "xyz"})
        assert r.status_code == 302, r.text
        login = r.headers["location"]
        page = c.get(login)
        assert "Claude" in page.text and "claude.ai/api/mcp/auth_callback" in page.text
        assert page.headers["x-frame-options"] == "DENY"
        bad = c.post(login, data={"passphrase": old_pw})
        assert bad.status_code == 200 and "Wrong passphrase" in bad.text
        ok = c.post(login, data={"passphrase": f" {pw} "})  # pasted with spaces
        assert ok.status_code == 302 and ok.headers["location"].startswith(cb), ok
        q = parse_qs(urlsplit(ok.headers["location"]).query)
        assert q["state"] == ["xyz"]
        assert c.get(login).status_code == 400  # login id is single-use
        tok = c.post(meta["token_endpoint"], data={"grant_type": "authorization_code", "code": q["code"][0],
                     "redirect_uri": cb, "client_id": reg["client_id"], "code_verifier": verifier}).json()
        assert "access_token" in tok, tok
        assert tok["access_token"] not in pathlib.Path(f"{tmp}/oauth.json").read_text()  # stored hashed
        h = {"Authorization": f"Bearer {tok['access_token']}", "Accept": "application/json, text/event-stream"}
        init = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
        assert init.status_code == 200, init.text
        h["mcp-session-id"] = init.headers["mcp-session-id"]
        c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert '"navigate"' in tools.text, tools.text[:300]
        # remote mode confines file paths to the output dir (no reading ~/.ssh, no writing ~/.bashrc)
        for name, args in (("upload_file", {"selector": "input", "paths": ["/etc/passwd"]}),
                           ("screenshot", {"path": "../../escape.png"})):
            r = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
            assert "must stay inside" in r.text, (name, r.text[:300])
        # no dot-folders (.git/config -> git runs fsmonitor outside the sandbox), no file:// or about: pages
        for name, args, want in (("download", {"url": "http://127.0.0.1:1/", "dest": ".git/config"}, "start with a dot"),
                                 ("screenshot", {"path": "x/.vscode/tasks.json"}, "start with a dot"),
                                 ("navigate", {"url": "file:///etc/passwd"}, "Only http"),
                                 ("navigate", {"url": "about:config"}, "Only http")):
            r = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
            assert want in r.text, (name, args, r.text[:300])
        # wrong Host header is refused (DNS rebinding guard)
        assert c.post("/mcp", headers={**h, "Host": "evil.example"}, json={}).status_code == 421
        # refresh rotates: new token works, old refresh token is dead
        new = c.post(meta["token_endpoint"], data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                     "client_id": reg["client_id"]}).json()
        assert "access_token" in new, new
        again = c.post(meta["token_endpoint"], data={"grant_type": "refresh_token",
                       "refresh_token": tok["refresh_token"], "client_id": reg["client_id"]})
        assert again.status_code == 400
        print("oauth_test: OK")
    finally:
        srv.terminate()
        srv.wait()


if __name__ == "__main__":
    main()
