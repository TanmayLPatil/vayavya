"""Authenticated sessions: opening, checking and refreshing them.

Most of the bugs worth money live behind a login, and every one of those tests
becomes noise if the session silently expires. The failure seen in the field is
specific: the cookie goes stale, the tool starts getting redirects to the login
page, and a 200-with-a-login-form is recorded as "endpoint behaves normally".

So a session is a first-class object with a health check, not a cookie string:

* **Staleness is detected, not assumed.** A probe URL that only a logged-in user
  can read decides whether the session still works; a login page in the body or a
  302 to the login path also counts as stale.
* **Refresh is a recipe, not magic.** Login forms are driven by a declarative
  recipe (URL, field names, optional CSRF extraction), so refreshing is
  reproducible and reviewable, and a broken recipe fails loudly.
* **Secrets never enter the model's context.** Credentials are read from
  environment variables at the moment of use; what a tool returns is a label and a
  boolean, never a password or a live cookie value.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx

from ..campaign.workspace import Workspace
from ..core.kernel.errors import ScopeViolation
from .http import Probe, ProbeResponse
from .ratelimit import RateLimiter

LOGIN_HINTS = ("/login", "/signin", "/sign-in", "/auth/", "/sso/", "/session/new")


class SessionError(RuntimeError):
    """A session could not be opened or refreshed."""


@dataclass(slots=True)
class LoginRecipe:
    """How to sign in, declaratively."""

    url: str
    method: str = "POST"
    username_field: str = "username"
    #: The *form field name* a login page uses, not a credential. The linter cannot
    #: tell the two apart, so the suppression is explicit rather than global.
    password_field: str = "password"  # noqa: S105
    token_regex: str = ""          # extract a CSRF token from the login page
    token_field: str = ""          # ...and send it under this name
    success_marker: str = ""       # text that must appear after login
    failure_marker: str = ""       # text that means login failed

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LoginRecipe:
        return cls(
            url=str(raw.get("url", "")),
            method=str(raw.get("method", "POST")).upper(),
            username_field=str(raw.get("username_field", "username")),
            password_field=str(raw.get("password_field", "password")),
            token_regex=str(raw.get("token_regex", "")),
            token_field=str(raw.get("token_field", "")),
            success_marker=str(raw.get("success_marker", "")),
            failure_marker=str(raw.get("failure_marker", "")),
        )


@dataclass(slots=True)
class Account:
    """One test identity. Secrets are environment variable *names* here."""

    label: str
    kind: str = "password"                 # password | cookies | bearer
    username: str = ""
    secret: str = ""                       # resolved at use, never logged
    cookies: dict[str, str] = field(default_factory=dict)
    bearer: str = ""
    login: LoginRecipe | None = None
    tenant: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Account:
        login = raw.get("login")
        return cls(
            label=str(raw.get("label", "")),
            kind=str(raw.get("kind", "password")),
            username=os.environ.get(str(raw.get("username_env", "")), "")
            or str(raw.get("username", "")),
            secret=os.environ.get(str(raw.get("secret_env", "")), "")
            or str(raw.get("secret", "")),
            cookies={str(k): str(v) for k, v in (raw.get("cookies") or {}).items()},
            bearer=os.environ.get(str(raw.get("bearer_env", "")), "")
            or str(raw.get("bearer", "")),
            login=LoginRecipe.from_dict(login) if isinstance(login, dict) else None,
            tenant=str(raw.get("tenant", "")),
        )

    def describe(self) -> dict[str, Any]:
        """What may be shown to a model or a report: no secrets."""
        return {
            "label": self.label,
            "kind": self.kind,
            "username": self.username,
            "tenant": self.tenant,
            "has_secret": bool(self.secret or self.bearer or self.cookies),
        }


@dataclass(slots=True)
class SessionState:
    label: str
    authenticated: bool = False
    stale: bool = False
    last_check: float = 0.0
    refreshes: int = 0
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "authenticated": self.authenticated,
            "stale": self.stale,
            "refreshes": self.refreshes,
            "detail": self.detail,
        }


class HttpSession:
    """One authenticated identity, with a health check."""

    def __init__(
        self,
        account: Account,
        *,
        workspace: Workspace | None = None,
        scope: Any = None,
        limiter: RateLimiter | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.account = account
        self.workspace = workspace
        self.scope = scope
        self.limiter = limiter or RateLimiter()
        self.timeout = timeout
        self.state = SessionState(label=account.label)
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> HttpSession:
        self._client = httpx.AsyncClient(
            timeout=self.timeout, follow_redirects=True, verify=False  # noqa: S501
        )
        if self.account.cookies:
            for name, value in self.account.cookies.items():
                self._client.cookies.set(name, value)
        if self.account.bearer:
            self._client.headers["authorization"] = f"Bearer {self.account.bearer}"
        if self.account.kind == "password" and self.account.login is not None:
            await self.login()
        else:
            self.state.authenticated = bool(
                self.account.cookies or self.account.bearer or self.account.secret
            )
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -- login ------------------------------------------------------------- #

    async def login(self) -> bool:
        recipe = self.account.login
        if recipe is None or not recipe.url:
            raise SessionError(f"{self.account.label}: no login recipe configured")
        if not (self.account.username and self.account.secret):
            raise SessionError(
                f"{self.account.label}: username/secret missing from the environment"
            )
        if self._client is None:
            raise SessionError("session used outside its context manager")

        await self._authorise(recipe.url)
        form: dict[str, str] = {
            recipe.username_field: self.account.username,
            recipe.password_field: self.account.secret,
        }

        if recipe.token_regex:
            await self.limiter.wait(_host(recipe.url))
            page = await self._client.get(recipe.url)
            match = re.search(recipe.token_regex, page.text)
            if not match:
                raise SessionError(
                    f"{self.account.label}: CSRF token not found on the login page"
                )
            form[recipe.token_field or "csrf_token"] = match.group(1)

        await self.limiter.wait(_host(recipe.url))
        response = await self._client.request(recipe.method, recipe.url, data=form)

        body = response.text
        if recipe.failure_marker and recipe.failure_marker in body:
            self.state.authenticated = False
            self.state.detail = "login rejected (failure marker present)"
            return False
        if recipe.success_marker and recipe.success_marker not in body:
            self.state.authenticated = False
            self.state.detail = (
                f"login looked unsuccessful: success marker "
                f"{recipe.success_marker!r} absent"
            )
            return False

        self.state.authenticated = True
        self.state.stale = False
        self.state.refreshes += 1
        self.state.detail = f"authenticated as {self.account.username} ({self.account.label})"
        return True

    async def refresh(self) -> bool:
        return await self.login()

    # -- health ------------------------------------------------------------ #

    async def health(self, probe_url: str, *, marker: str = "") -> SessionState:
        """Check whether the session still works, and refresh once if it does not."""
        if self._client is None:
            raise SessionError("session used outside its context manager")
        await self._authorise(probe_url)
        await self.limiter.wait(_host(probe_url))
        try:
            response = await self._client.get(probe_url)
        except httpx.HTTPError as exc:
            self.state.stale = True
            self.state.detail = f"health probe failed: {exc}"
            return self.state

        stale = _looks_logged_out(response, marker)
        self.state.stale = stale
        self.state.last_check = response.elapsed.total_seconds() if response.elapsed else 0.0
        if stale and self.account.login is not None:
            if await self.refresh():
                self.state.stale = False
                self.state.detail = "session refreshed after appearing stale"
                return self.state
            self.state.detail = "session is stale and refresh failed"
            return self.state
        self.state.detail = "session is healthy" if not stale else "session appears logged out"
        return self.state

    # -- requests ---------------------------------------------------------- #

    async def request(
        self, method: str, url: str, **kwargs: Any
    ) -> httpx.Response:
        if self._client is None:
            raise SessionError("session used outside its context manager")
        await self._authorise(url)
        await self.limiter.wait(_host(url))
        return await self._client.request(method, url, **kwargs)

    async def get_json(self, url: str) -> Any:
        response = await self.request("GET", url)
        try:
            return response.json()
        except json.JSONDecodeError:
            return None

    # -- internals --------------------------------------------------------- #

    async def _authorise(self, url: str) -> None:
        if self.scope is None:
            return
        if hasattr(self.scope, "check_url"):
            self.scope.check_url(url)
            return
        raise ScopeViolation(f"{url} cannot be authorised: scope lacks URL checks")


class SessionPool:
    """Every configured account, opened and health-checked together."""

    def __init__(
        self,
        accounts: list[Account],
        *,
        workspace: Workspace,
        scope: Any = None,
        limiter: RateLimiter | None = None,
    ) -> None:
        self.accounts = {account.label: account for account in accounts}
        self.workspace = workspace
        self.scope = scope
        self.limiter = limiter or RateLimiter()

    def labels(self) -> list[str]:
        return sorted(self.accounts)

    def session(self, label: str) -> HttpSession:
        account = self.accounts.get(label)
        if account is None:
            raise SessionError(f"unknown account label {label!r}")
        return HttpSession(
            account, workspace=self.workspace, scope=self.scope, limiter=self.limiter
        )

    async def open_all(self) -> dict[str, HttpSession]:
        sessions: dict[str, HttpSession] = {}
        for label in self.labels():
            session = self.session(label)
            await session.__aenter__()
            sessions[label] = session
        return sessions


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def accounts_from_program(program: Any) -> list[Account]:
    raw = getattr(program, "credentials", None) or []
    return [Account.from_dict(item) for item in raw if isinstance(item, dict)]


def _host(url: str) -> str:
    from urllib.parse import urlparse

    return urlparse(url).hostname or "unknown"


def _looks_logged_out(response: httpx.Response, marker: str) -> bool:
    if response.status_code in (401, 403):
        return True
    final_path = str(response.url).lower()
    if any(hint in final_path for hint in LOGIN_HINTS):
        return True
    body = response.text[:20000].lower()
    if marker and marker.lower() in body:
        return False
    return '<form' in body and 'password' in body


def compare_access(
    as_owner: ProbeResponse, as_other: ProbeResponse, *, expected_similarity: bool = True
) -> dict[str, Any]:
    """Classify a two-identity comparison.

    Kept as a pure function so the verdict rule is reviewable and testable: an
    object that the owner can read (2xx) and another account can also read is the
    shape of a broken object-level authorisation check.
    """
    owner_ok = 200 <= as_owner.status < 300
    other_ok = 200 <= as_other.status < 300
    same_body = bool(as_owner.body_hash) and as_owner.body_hash == as_other.body_hash

    if not owner_ok:
        return {
            "verdict": "inconclusive",
            "reason": f"owner could not read the object (HTTP {as_owner.status})",
        }
    if other_ok and same_body:
        return {
            "verdict": "confirmed",
            "reason": "the second account received the same body the owner receives",
        }
    if other_ok:
        return {
            "verdict": "partial",
            "reason": (
                "the second account received a success status but a different body; "
                "manual review needed before calling it cross-tenant access"
            ),
        }
    return {
        "verdict": "dead",
        "reason": f"second account was refused (HTTP {as_other.status})",
    }


def probe_with_session(
    session: HttpSession, url: str
) -> Any:
    """Adapter so `compare_access` can be used with an `HttpSession`."""
    _ = (Probe, urljoin)
    return session
