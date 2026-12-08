"""OAuth for running burrow-browser as a remote (claude.ai custom connector) server.

Enabled only when BURROW_BROWSER_PUBLIC_URL is set (e.g. https://host.tailnet.ts.net).
Single user: the login page asks for a passphrase whose sha256 lives in the state file.
`python oauth.py new-passphrase` makes one and prints it once.
State (clients, hashed tokens) persists in BURROW_BROWSER_STATE (default
~/.local/state/burrow-browser/oauth.json, mode 0600) so restarts don't sign claude.ai out.
"""

import asyncio
import hashlib
import hmac
import html
import json
import os
import pathlib
import secrets
import sys
import time

from mcp.server.auth.provider import (
    AccessToken,
    RegistrationError,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

STATE = pathlib.Path(os.environ.get("BURROW_BROWSER_STATE", "~/.local/state/burrow-browser/oauth.json")).expanduser()
ACCESS_TTL = 3600
REFRESH_TTL = 30 * 86400
MAX_CLIENTS = 50  # registration is open (claude.ai uses DCR); cap what strangers can write to disk
# Only these exact callback URLs may receive authorization codes, so a stranger can't register a client
# that sends your login to their own site (phishing). Comma-separated.
REDIRECT_URIS = set(os.environ.get("BURROW_BROWSER_REDIRECT_URIS",
                                   "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback").split(","))
MAX_PENDING = 200  # unauthenticated /authorize requests parked at once


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _load() -> dict:
    try:
        return json.loads(STATE.read_text())
    except FileNotFoundError:
        return {}


def _save(d: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.touch(mode=0o600)
    tmp.write_text(json.dumps(d))
    tmp.replace(STATE)


class Provider:
    """OAuthAuthorizationServerProvider. Tokens stored only as sha256 hashes."""

    def __init__(self, public_url: str):
        self.public_url = public_url
        if not _load().get("passphrase_sha256"):
            sys.exit(f"burrow-browser: no passphrase set, run: {sys.executable} {__file__} new-passphrase")
        self.pending: dict[str, tuple[float, str, AuthorizationParams]] = {}  # login id -> (expiry, client_id, params)
        self.codes: dict[str, AuthorizationCode] = {}

    # State is re-read from disk on every call, so `new-passphrase` takes effect live and a
    # running server never writes a stale passphrase hash back over a new one.
    @staticmethod
    def _d() -> dict:
        d = _load()
        for k in ("clients", "access", "refresh"):
            d.setdefault(k, {})
        return d

    @staticmethod
    def _prune_and_save(d: dict):
        now = time.time()
        for k in ("access", "refresh"):
            d[k] = {h: t for h, t in d[k].items() if not t.get("expires_at") or t["expires_at"] > now}
        _save(d)

    # --- clients
    async def get_client(self, client_id):
        c = self._d()["clients"].get(client_id)
        return OAuthClientInformationFull.model_validate(c) if c else None

    async def register_client(self, client_info):
        for uri in client_info.redirect_uris or []:
            if str(uri) not in REDIRECT_URIS:
                raise RegistrationError("invalid_redirect_uri", f"Only {', '.join(sorted(REDIRECT_URIS))}.")
        d = self._d()
        clients = d["clients"]
        in_use = {t["client_id"] for k in ("access", "refresh") for t in d[k].values()}
        while len(clients) >= MAX_CLIENTS:  # evict the oldest client nobody is signed in with
            idle = [k for k in clients if k not in in_use]
            if not idle:
                raise RegistrationError("invalid_client_metadata", "Too many registered clients.")
            clients.pop(min(idle, key=lambda k: clients[k].get("client_id_issued_at") or 0))
        clients[client_info.client_id] = client_info.model_dump(mode="json", exclude_none=True)
        self._prune_and_save(d)

    # --- authorize: park the request, send the browser to our login page
    async def authorize(self, client, params):
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v[0] > now}
        while len(self.pending) >= MAX_PENDING:  # dicts keep insertion order: drop the oldest
            self.pending.pop(next(iter(self.pending)))
        lid = secrets.token_urlsafe(24)
        self.pending[lid] = (now + 600, client.client_id, params)
        return f"{self.public_url}/login?id={lid}"

    async def login(self, request: Request) -> Response:
        lid = request.query_params.get("id", "")
        entry = self.pending.get(lid)
        if not entry or entry[0] < time.time():
            return HTMLResponse("Login link expired. Start the connection again from Claude.", 400)
        _, client_id, params = entry
        client = self._d()["clients"].get(client_id, {})
        error = ""
        if request.method == "POST":
            form = await request.form()
            given = _h(str(form.get("passphrase", "")).strip())  # pasted passphrases often carry a space
            if hmac.compare_digest(given, _load().get("passphrase_sha256", "")):
                del self.pending[lid]
                code = secrets.token_urlsafe(32)
                self.codes[code] = AuthorizationCode(
                    code=code, scopes=params.scopes or [], expires_at=time.time() + 300, client_id=client_id,
                    code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
                    redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                    resource=params.resource, subject="owner")
                return RedirectResponse(construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state), 302)
            await asyncio.sleep(2)  # ponytail: per-request delay only; passphrase is 144-bit random so brute force is moot
            error = "<p style='color:#b00'>Wrong passphrase.</p>"
        name = html.escape(client.get("client_name") or "Unknown app")
        dest = html.escape(str(params.redirect_uri).split("?")[0])
        page = f"""<!doctype html><meta name=viewport content="width=device-width"><title>burrow-browser sign-in</title>
<body style="font:16px system-ui;max-width:28em;margin:4em auto;padding:0 1em">
<h2>burrow-browser</h2><p><b>{name}</b> wants to use your browser tools.<br>
It will be sent to <code>{dest}</code>. Only continue if you started this.</p>{error}
<form method=post><input type=password name=passphrase autofocus autocomplete=current-password
 placeholder=Passphrase style="width:100%;padding:.5em;font:inherit"><p><button style="padding:.5em 1em;font:inherit">Allow</button></p></form>"""
        return HTMLResponse(page, headers={"X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'",
                                           "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    # --- codes and tokens
    async def load_authorization_code(self, client, authorization_code):
        c = self.codes.get(authorization_code)
        return c if c and c.client_id == client.client_id else None

    def _issue(self, client_id, scopes, resource) -> OAuthToken:
        now = int(time.time())
        at, rt = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        base = {"client_id": client_id, "scopes": scopes, "resource": resource, "subject": "owner"}
        d = self._d()
        d["access"][_h(at)] = {**base, "expires_at": now + ACCESS_TTL}
        d["refresh"][_h(rt)] = {**base, "expires_at": now + REFRESH_TTL}
        self._prune_and_save(d)
        return OAuthToken(access_token=at, expires_in=ACCESS_TTL, refresh_token=rt,
                          scope=" ".join(scopes) or None)

    async def exchange_authorization_code(self, client, authorization_code):
        self.codes.pop(authorization_code.code, None)
        return self._issue(client.client_id, authorization_code.scopes, authorization_code.resource)

    async def load_refresh_token(self, client, refresh_token):
        t = self._d()["refresh"].get(_h(refresh_token))
        if t and t["client_id"] == client.client_id:
            return RefreshToken(token=refresh_token, **t)
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        d = self._d()
        d["refresh"].pop(_h(refresh_token.token), None)  # rotate
        self._prune_and_save(d)
        return self._issue(client.client_id, scopes or refresh_token.scopes, refresh_token.resource)

    async def load_access_token(self, token):
        t = self._d()["access"].get(_h(token))
        if t and t["expires_at"] > time.time():
            return AccessToken(token=token, **t)
        return None

    async def revoke_token(self, token):
        d = self._d()
        d["access"].pop(_h(token.token), None)
        d["refresh"].pop(_h(token.token), None)
        self._prune_and_save(d)


def fastmcp_kwargs() -> dict:
    """Extra FastMCP(...) kwargs; empty (stdio, no auth) unless BURROW_BROWSER_PUBLIC_URL is set."""
    public = os.environ.get("BURROW_BROWSER_PUBLIC_URL", "").rstrip("/")
    if not public:
        return {}
    provider = Provider(public)
    host = public.split("://", 1)[1]
    return {
        "host": "127.0.0.1",
        "port": int(os.environ.get("BURROW_BROWSER_PORT", "8765")),
        "auth_server_provider": provider,
        "auth": AuthSettings(issuer_url=public, resource_server_url=f"{public}/mcp",
                             client_registration_options=ClientRegistrationOptions(enabled=True),
                             revocation_options=RevocationOptions(enabled=True), validate_token_resource=False),
        "transport_security": TransportSecuritySettings(
            allowed_hosts=[host, "127.0.0.1:*", "localhost:*"],
            allowed_origins=[public, "https://claude.ai", "http://127.0.0.1:*", "http://localhost:*"]),
    }


def install_login_route(mcp) -> None:
    if mcp._auth_server_provider:
        mcp.custom_route("/login", methods=["GET", "POST"])(mcp._auth_server_provider.login)


if __name__ == "__main__" and sys.argv[1:] == ["new-passphrase"]:
    pw = secrets.token_urlsafe(18)
    d = _load()
    d["passphrase_sha256"] = _h(pw)
    d["access"], d["refresh"] = {}, {}  # new passphrase signs everyone out
    _save(d)
    print(pw)
