#!/usr/bin/env python3
"""Independent OAuth 2.1 client for the Rust gateway stage-2 acceptance suite.

Standard library only (urllib, hashlib, base64, secrets, re, json). It does
NOT reuse the A line's Rust client, and it does not import any gateway code.

Wire contract: see SPEC.md stage 2. Behaviour reference is the previous
gateway's endpoint shape: discovery-driven endpoints, DCR, authorize -> 303
to /admin/oauth/authorize, consent page hidden inputs, consent POST,
form-encoded /token with client_secret_post, RFC 8707 resource indicator,
PKCE S256.

MCP failure verdict follows the general's ruling on the error:null case:
a tool failure is judged by ``isError`` + ``content[0].text``, never by the
top-level ``error`` field alone. ``call_tool`` therefore returns ok=False
with the downstream text whenever result.isError is true, and callers treat
"isError with downstream text" as "reached the correct downstream".
"""

import base64
import hashlib
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request

PROTOCOL_VERSION = "2024-11-05"
REDIRECT_URI = "http://127.0.0.1:18099/callback"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce_pair():
    """Return (verifier, challenge) per RFC 7636, S256."""
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def _norm_headers(msg):
    """Response headers as a plain dict with lowercased names.

    Header names are case-insensitive (RFC 9110 §5.1); hyper lowercases
    them on the wire (set-cookie, location, ...), so a plain dict built
    from the response keeps the wire case and a .get("Set-Cookie") misses.
    Normalize once here; every lookup below uses lowercase names.
    """
    return {k.lower(): v for k, v in msg.items()}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Opener that does NOT follow redirects, so 302/303 Location is visible."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _parse_stream_body(text):
    """Return the JSON-RPC message in a response body (bare JSON or SSE)."""
    text = text.strip()
    if not text:
        return None
    if text.startswith("{"):
        return json.loads(text)
    messages = []
    for line in text.splitlines():
        if line.startswith("data: "):
            try:
                messages.append(json.loads(line[6:]))
            except json.JSONDecodeError:
                continue
    return messages[0] if messages else None


class OAuthClient:
    """One OAuth dance against a gateway base URL (http://host:port)."""

    def __init__(self, base_url, timeout=20.0):
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.opener = urllib.request.build_opener(NoRedirect)
        self.discovery = None
        self.admin_cookie = None
        self.admin_csrf = None

    # ---- low level -------------------------------------------------

    def _req(self, url, method="GET", body=None, data=None, headers=None):
        """Return (status, headers_dict, body_text). Never raises for HTTP errors."""
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        elif data is not None:
            payload = data if isinstance(data, bytes) else data.encode()
        req = urllib.request.Request(url, data=payload, method=method, headers=hdrs)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return resp.status, _norm_headers(resp.headers), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, _norm_headers(e.headers), e.read().decode("utf-8", "replace")
        except Exception as e:
            return 0, {}, f"CONN-ERR: {e}"

    def _json(self, text):
        try:
            return json.loads(text)
        except Exception:
            return None

    # ---- discovery -------------------------------------------------

    def fetch_discovery(self):
        st, _, txt = self._req(self.base + "/.well-known/oauth-authorization-server")
        if st != 200:
            return st, None
        self.discovery = self._json(txt)
        return st, self.discovery

    def http_url(self, url):
        """Discovery advertises https issuer URLs; the test instance serves
        plain HTTP: reuse the path on this base (same as the :18003 script)."""
        if not url:
            return None
        return self.base + urllib.parse.urlparse(url).path

    def endpoint(self, key):
        if not self.discovery:
            return None
        return self.http_url(self.discovery.get(key))

    # ---- admin session (machine-side consent) ----------------------

    def admin_login(self, username, password):
        """POST /admin/api/session/login -> (ok, detail). Keeps cookie+csrf."""
        st, hdrs, txt = self._req(
            self.base + "/admin/api/session/login", "POST",
            body={"username": username, "password": password})
        if st != 200:
            return False, f"admin login status={st} body={txt[:200]}"
        login = self._json(txt) or {}
        cookie = ""
        for part in hdrs.get("set-cookie", "").split(";"):
            part = part.strip()
            if part.startswith("1mcp_admin_session="):
                cookie = part.split(";", 1)[0]
                break
        if not cookie:
            return False, "no admin session cookie"
        self.admin_cookie = cookie
        self.admin_csrf = login.get("csrfToken")
        return True, "ok"

    def _auth_headers(self, extra=None):
        hdrs = {}
        if self.admin_cookie:
            hdrs["Cookie"] = self.admin_cookie
        if extra:
            hdrs.update(extra)
        return hdrs

    # ---- DCR (RFC 7591) --------------------------------------------

    def register(self, scope=None, redirect_uri=REDIRECT_URI, extra=None):
        reg_ep = self.endpoint("registration_endpoint")
        if not reg_ep:
            return 0, None, "no registration_endpoint in discovery"
        body = {
            "client_name": "b-line-oauth-acceptance",
            "redirect_uris": [redirect_uri] if redirect_uri is not None else None,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        }
        if scope:
            body["scope"] = scope
        if extra:
            body.update(extra)
        if body.get("redirect_uris") is None:
            del body["redirect_uris"]
        st, _, txt = self._req(reg_ep, "POST", body=body)
        return st, self._json(txt), txt[:300]

    # ---- authorize / consent ---------------------------------------

    def authorize(self, client_id, scope=None, redirect_uri=REDIRECT_URI,
                  challenge=None, method="S256", state=None, resource=None,
                  response_type="code", extra_params=None):
        auth_ep = self.endpoint("authorization_endpoint")
        if not auth_ep:
            return 0, {}, "", "no authorization_endpoint in discovery"
        params = {
            "response_type": response_type,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
        }
        if challenge is not None:
            params["code_challenge"] = challenge
            params["code_challenge_method"] = method
        if state is not None:
            params["state"] = state
        if scope:
            params["scope"] = scope
        if resource:
            params["resource"] = resource
        if extra_params:
            params.update(extra_params)
        q = urllib.parse.urlencode(params)
        st, hdrs, txt = self._req(auth_ep + "?" + q, headers=self._auth_headers())
        return st, hdrs, txt, ""

    def consent_page(self, location):
        """GET the consent page a 302/303 Location points at."""
        url = self.base + urllib.parse.urlparse(location).path
        qs = urllib.parse.urlparse(location).query
        if qs:
            url += "?" + qs
        return self._req(url, headers=self._auth_headers())

    @staticmethod
    def parse_consent_page(html):
        """Return (auth_request_id, csrf_token) from hidden inputs."""
        m_id = re.search(r'name="auth_request_id"[^>]*value="([^"]+)"', html)
        m_csrf = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
        return (m_id.group(1) if m_id else None,
                m_csrf.group(1) if m_csrf else None)

    def consent(self, csrf_token, auth_request_id, action="approve", scopes=None):
        body = {"csrf_token": csrf_token, "auth_request_id": auth_request_id,
                "action": action}
        if scopes:
            body["scopes"] = scopes
        st, hdrs, txt = self._req(
            self.base + "/admin/oauth/consent", "POST",
            body=body, headers=self._auth_headers())
        return st, hdrs, txt

    # ---- token / refresh / revoke ----------------------------------

    def token(self, form_fields):
        token_ep = self.endpoint("token_endpoint")
        if not token_ep:
            return 0, None, "no token_endpoint in discovery"
        form = urllib.parse.urlencode(form_fields)
        st, _, txt = self._req(
            token_ep, "POST", data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        return st, self._json(txt), txt[:300]

    def exchange_code(self, code, verifier, client_id, client_secret=None,
                      redirect_uri=REDIRECT_URI):
        fields = {
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": redirect_uri, "code_verifier": verifier,
            "client_id": client_id,
        }
        if client_secret:
            fields["client_secret"] = client_secret
        return self.token(fields)

    def refresh(self, refresh_token, client_id, client_secret=None):
        fields = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        }
        if client_secret:
            fields["client_secret"] = client_secret
        return self.token(fields)

    def revoke(self, token, token_type_hint=None, client_id=None, client_secret=None):
        rev_ep = self.endpoint("revocation_endpoint")
        if not rev_ep:
            return 0, None, "no revocation_endpoint in discovery"
        fields = {"token": token}
        if token_type_hint:
            fields["token_type_hint"] = token_type_hint
        if client_id:
            fields["client_id"] = client_id
        if client_secret:
            fields["client_secret"] = client_secret
        form = urllib.parse.urlencode(fields)
        st, _, txt = self._req(
            rev_ep, "POST", data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        return st, self._json(txt), txt[:300]

    # ---- full happy-path dance -------------------------------------

    def full_flow(self, scope, resource=True):
        """DCR -> authorize -> consent page -> consent -> code exchange.

        Returns a dict with status info; on success includes client_id,
        client_secret, code, tokens (access_token, refresh_token, ...).
        Mirrors the :18003 script's oauth_token_with_scope, but returns the
        whole token set instead of only the access token.
        """
        out = {"ok": False}
        st, disc = self.fetch_discovery()
        if st != 200 or not disc:
            out["error"] = f"discovery status={st}"
            return out
        st, reg, raw = self.register(scope=scope)
        if st not in (200, 201) or not reg or not reg.get("client_id"):
            out["error"] = f"DCR status={st} body={raw}"
            return out
        client_id = reg.get("client_id")
        client_secret = reg.get("client_secret")
        out.update({"client_id": client_id, "client_secret": client_secret})
        verifier, challenge = pkce_pair()
        state = secrets.token_hex(8)
        res = disc.get("issuer") if resource else None
        st, hdrs, txt, _ = self.authorize(
            client_id, scope=scope, challenge=challenge, state=state, resource=res)
        if st not in (302, 303):
            out["error"] = f"authorize status={st} body={txt[:200]}"
            return out
        loc = hdrs.get("location", "")
        st, _, txt = self.consent_page(loc)
        if st != 200:
            out["error"] = f"consent page status={st} body={txt[:200]}"
            return out
        auth_request_id, page_csrf = self.parse_consent_page(txt)
        if not auth_request_id:
            out["error"] = "no auth_request_id in consent page"
            return out
        st, hdrs, txt = self.consent(page_csrf or self.admin_csrf,
                                     auth_request_id, scopes=scope)
        if st not in (200, 302, 303):
            out["error"] = f"consent status={st} body={txt[:200]}"
            return out
        loc = hdrs.get("location", "")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        code = (qs.get("code") or [None])[0]
        got_state = (qs.get("state") or [None])[0]
        if not code:
            out["error"] = f"no code in consent redirect {loc[:200]}"
            return out
        if got_state != state:
            out["error"] = f"state mismatch: sent {state} got {got_state}"
            return out
        st, tok, raw = self.exchange_code(code, verifier, client_id, client_secret)
        if st != 200 or not tok or not tok.get("access_token"):
            out["error"] = f"token status={st} body={raw}"
            return out
        out.update({"ok": True, "code": code, "tokens": tok,
                    "verifier": verifier, "state": state})
        return out


class BearerMCPClient:
    """One MCP session over Streamable HTTP with a Bearer token.

    Same wire shape as tests/mcp_client.py HttpMCPClient (initialize +
    notifications/initialized, Mcp-Session-Id, SSE-or-JSON bodies), plus an
    Authorization header and HTTP-status visibility (a 401 must surface as
    a 401, not as a JSON-RPC error). Failure verdict follows the isError
    rule: result.isError + content[0].text is the failure signal.
    """

    def __init__(self, base_url, bearer=None, preset=None, timeout=10.0):
        self.url = f"{base_url}?preset={preset}" if preset else base_url
        self.bearer = bearer
        self.timeout = timeout
        self.session_id = None
        self._next_id = 0

    def _headers(self):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.bearer:
            headers["Authorization"] = f"Bearer {self.bearer}"
        return headers

    def _post(self, body, method="POST"):
        req = urllib.request.Request(
            self.url, data=json.dumps(body).encode() if body is not None else None,
            headers=self._headers(), method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.headers.get("Mcp-Session-Id"), resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, None, err.read().decode()

    def connect(self):
        """initialize. Returns (http_status, server_info_or_None, raw)."""
        self._next_id += 1
        rid = f"r{self._next_id}"
        st, sid, raw = self._post({
            "jsonrpc": "2.0", "id": rid, "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "b-line-oauth-acceptance", "version": "0.1.0"},
            }})
        if st != 200:
            return st, None, raw[:300]
        if not sid:
            return st, None, f"no session id, body={raw[:300]!r}"
        self.session_id = sid
        msg = _parse_stream_body(raw)
        if msg is None or "result" not in msg:
            return st, None, f"initialize failed: {raw[:300]!r}"
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return st, msg["result"].get("serverInfo", {}), raw

    def list_tools(self):
        """Returns (http_status, tools_or_None, raw)."""
        self._next_id += 1
        rid = f"r{self._next_id}"
        st, _, raw = self._post(
            {"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {}})
        if st != 200:
            return st, None, raw[:300]
        msg = _parse_stream_body(raw)
        if msg is None or "error" in msg:
            return st, None, raw[:300]
        return st, msg.get("result", {}).get("tools", []), raw

    def call_tool(self, name, arguments=None):
        """Returns dict: ok / is_error / text / error / elapsed / raw.

        ok=True: tool succeeded.
        ok=False + is_error=True: the tool failed per MCP semantics
        (result.isError, detail in content[0].text) -- this counts as
        "reached the correct downstream" when the text names a downstream
        failure, NOT as a routing failure.
        ok=False + error set: top-level JSON-RPC error (e.g. -32007
        Unauthorized for an allow-list denial, -32601 unknown tool).
        """
        import time
        self._next_id += 1
        rid = f"r{self._next_id}"
        t0 = time.perf_counter()
        st, _, raw = self._post({
            "jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}}})
        elapsed = (time.perf_counter() - t0) * 1000.0
        if st != 200:
            return {"ok": False, "is_error": False, "http_status": st,
                    "error": {"code": None, "message": f"HTTP {st}: {raw[:200]}"},
                    "text": "", "elapsed_ms": elapsed, "raw": raw}
        msg = _parse_stream_body(raw)
        if msg is None:
            return {"ok": False, "is_error": False, "http_status": st,
                    "error": {"code": None, "message": "unparseable response"},
                    "text": "", "elapsed_ms": elapsed, "raw": raw}
        if "error" in msg:
            return {"ok": False, "is_error": False, "http_status": st,
                    "error": msg["error"], "text": "", "elapsed_ms": elapsed, "raw": msg}
        result = msg.get("result", {})
        if result.get("isError"):
            texts = [c.get("text", "") for c in result.get("content", [])]
            return {"ok": False, "is_error": True, "http_status": st,
                    "error": None, "text": " ".join(texts),
                    "elapsed_ms": elapsed, "raw": msg}
        return {"ok": True, "is_error": False, "http_status": st,
                "error": None, "text": "",
                "result": result, "elapsed_ms": elapsed, "raw": msg}

    def close(self):
        if not self.session_id:
            return
        req = urllib.request.Request(
            self.url, headers={"Mcp-Session-Id": self.session_id}, method="DELETE")
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                resp.read()
        except Exception:
            pass
        self.session_id = None
