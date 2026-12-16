"""Identity mapping and cross-account access checks.

An IDOR result is only worth reporting if the engine knows *whose* object it read.
The failure this module exists to prevent is the one seen in the field: an agent
reads a victim id out of a test account it happens to own, then reports "cross-
tenant access" on the strength of a number that came from the attacker's own
session.

So identity is captured deterministically and recorded before any comparison:

* **who you are** — user id, email, tenant and roles, extracted from a profile
  endpoint by configured or conventional field names;
* **what you own** — object ids listed for that identity;
* **who the object belongs to** — the comparison is *owner reads own object, other
  account reads the same URL*, and the verdict distinguishes "same body" (proof),
  "success but different body" (needs review) and "refused" (dead).

The three-object cap is enforced here in code, not suggested in a prompt: proving a
boundary takes the smallest request that demonstrates it, not a crawl of every id.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

from ..campaign.workspace import Workspace
from .http import ProbeResponse
from .session import HttpSession, SessionError, compare_access

#: Conventional field names, tried in order when no mapping is configured.
ID_FIELDS = ("id", "user_id", "userId", "sub", "uid", "account_id", "accountId")
EMAIL_FIELDS = ("email", "mail", "preferred_username", "upn")
TENANT_FIELDS = ("tenant", "tenant_id", "tenantId", "org", "org_id", "organisation_id",
                 "organization_id", "workspace", "workspace_id", "company")
ROLE_FIELDS = ("roles", "role", "groups", "scope", "permissions")

MAX_NON_OWNED_PROBES = 3


class IdentityError(RuntimeError):
    """Identity could not be established, so comparisons cannot be trusted."""


@dataclass(slots=True)
class Identity:
    label: str
    user_id: str = ""
    email: str = ""
    tenant: str = ""
    roles: list[str] = field(default_factory=list)
    owned: list[str] = field(default_factory=list)
    captured_at: str = ""
    source: str = ""

    @property
    def usable(self) -> bool:
        return bool(self.user_id or self.email or self.owned)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "user_id": self.user_id,
            "email": self.email,
            "tenant": self.tenant,
            "roles": self.roles,
            "owned": self.owned,
            "captured_at": self.captured_at,
            "source": self.source,
        }


class IdentityLedger:
    """Who each account is, and what it owns, recorded per campaign."""

    def __init__(self, workspace: Workspace, campaign_id: str) -> None:
        self.workspace = workspace
        self.campaign_id = campaign_id
        self.path = "raw/identities.jsonl"
        self._identities: dict[str, Identity] = {}
        self._load()

    def _load(self) -> None:
        if not self.workspace.exists(self.path):
            return
        for row in self.workspace.read_jsonl(self.path):
            identity = Identity(
                label=str(row.get("label", "")),
                user_id=str(row.get("user_id", "")),
                email=str(row.get("email", "")),
                tenant=str(row.get("tenant", "")),
                roles=[str(item) for item in row.get("roles") or []],
                owned=[str(item) for item in row.get("owned") or []],
                captured_at=str(row.get("captured_at", "")),
                source=str(row.get("source", "")),
            )
            if identity.label:
                self._identities[identity.label] = identity

    def record(self, identity: Identity) -> None:
        if not identity.label:
            raise IdentityError("identity has no account label")
        self._identities[identity.label] = identity
        self.workspace.append_jsonl(self.path, identity.to_dict())

    def get(self, label: str) -> Identity | None:
        return self._identities.get(label)

    def all(self) -> list[Identity]:
        return list(self._identities.values())

    def distinguish(self, first: str, second: str) -> tuple[bool, str]:
        """Are two accounts provably different identities?

        A comparison between two logins to the same user proves nothing about
        tenant isolation, and this is the check that catches it.
        """
        a, b = self.get(first), self.get(second)
        if a is None or b is None:
            return False, "both identities must be captured before comparison"
        if a.user_id and b.user_id:
            if a.user_id == b.user_id:
                return False, "both accounts resolve to the same user id"
            return True, f"{a.user_id} vs {b.user_id}"
        if a.email and b.email:
            if a.email.lower() == b.email.lower():
                return False, "both accounts share an email"
            return True, f"{a.email} vs {b.email}"
        if a.owned and b.owned and set(a.owned).isdisjoint(b.owned):
            return True, "accounts own disjoint object sets"
        return False, "identities cannot be told apart from the captured data"


# --------------------------------------------------------------------------- #
# Capture
# --------------------------------------------------------------------------- #


def extract_identity(
    payload: Any,
    *,
    label: str = "",
    mapping: dict[str, str] | None = None,
) -> Identity:
    """Pull id/email/tenant/roles out of a profile document."""
    if not isinstance(payload, (dict, list)):
        return Identity(label=label)

    document = payload if isinstance(payload, dict) else (payload[0] if payload else {})
    # Real APIs commonly wrap the profile in an envelope. Unwrap the usual suspects
    # before giving up on identity capture.
    if isinstance(document, dict) and not any(key in document for key in ID_FIELDS + EMAIL_FIELDS):
        for wrapper in ("data", "user", "result", "profile"):
            inner = document.get(wrapper)
            if isinstance(inner, dict):
                document = inner
                break

    def pick(names: tuple[str, ...]) -> str:
        mapping_local = mapping or {}
        for name in names:
            key = mapping_local.get(name.split("_")[0], name)
            if isinstance(document.get(key), (str, int)):
                return str(document[key])
        return ""

    roles_raw = None
    for name in ROLE_FIELDS:
        if name in document:
            roles_raw = document[name]
            break
    roles: list[str] = []
    if isinstance(roles_raw, list):
        roles = [str(item) for item in roles_raw]
    elif isinstance(roles_raw, str):
        roles = [item.strip() for item in roles_raw.split() if item.strip()]

    return Identity(
        label=label,
        user_id=pick(ID_FIELDS),
        email=pick(EMAIL_FIELDS),
        tenant=pick(TENANT_FIELDS),
        roles=roles,
        captured_at=_now(),
        source="profile",
    )


async def capture_identity(
    session: HttpSession,
    profile_url: str,
    *,
    mapping: dict[str, str] | None = None,
) -> Identity:
    if not profile_url:
        raise IdentityError(f"{session.account.label}: no profile URL configured")
    payload = await session.get_json(profile_url)
    if payload is None:
        raise IdentityError(
            f"{session.account.label}: profile endpoint returned no JSON"
        )
    identity = extract_identity(payload, label=session.account.label, mapping=mapping)
    if not identity.usable:
        raise IdentityError(
            f"{session.account.label}: profile contained none of the expected identity "
            f"fields; configure identity.fields in the programme"
        )
    return identity


async def capture_owned(
    identity: Identity, session: HttpSession, list_url: str, *, id_field: str = "id"
) -> Identity:
    payload = await session.get_json(list_url)
    ids: list[str] = []
    items = payload if isinstance(payload, list) else None
    if items is None and isinstance(payload, dict):
        for key in ("items", "data", "results", "records"):
            if isinstance(payload.get(key), list):
                items = payload[key]
                break
    for item in items or []:
        if isinstance(item, dict) and item.get(id_field) is not None:
            ids.append(str(item[id_field]))
    identity.owned = sorted(set(ids))
    return identity


# --------------------------------------------------------------------------- #
# Cross-account comparison
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class _Budget:
    used: int = 0

    def spend(self) -> None:
        if self.used >= MAX_NON_OWNED_PROBES:
            raise IdentityError(
                f"non-owned object cap reached ({MAX_NON_OWNED_PROBES}); proving the "
                "boundary is enough, enumerating every object is not"
            )
        self.used += 1


async def compare_object_access(
    owner: HttpSession,
    other: HttpSession,
    url: str,
    *,
    budget: _Budget | None = None,
) -> dict[str, Any]:
    """Owner reads its own object; the other account reads the same URL."""
    budget = budget or _Budget()
    budget.spend()

    owner_response = await owner.request("GET", url)
    other_response = await other.request("GET", url)

    as_owner = _to_probe(owner_response, url)
    as_other = _to_probe(other_response, url)
    verdict = compare_access(as_owner, as_other)

    return {
        **verdict,
        "url": url,
        "owner": {"label": owner.account.label, "status": as_owner.status},
        "other": {"label": other.account.label, "status": as_other.status},
        "owner_body_hash": as_owner.body_hash[:16],
        "other_body_hash": as_other.body_hash[:16],
    }


async def prove_idor(
    sessions: dict[str, HttpSession],
    identities: IdentityLedger,
    *,
    candidates: list[dict[str, str]],
    budget: _Budget | None = None,
) -> list[dict[str, Any]]:
    """Run at most three cross-account comparisons.

    `candidates` are `{owner: label, other: label, url: ...}` chosen from the
    owner's owned objects — never from an arbitrary id, because an id the engine
    did not see the owner read is not evidence of ownership.
    """
    budget = budget or _Budget()
    results: list[dict[str, Any]] = []
    for candidate in candidates[:MAX_NON_OWNED_PROBES]:
        owner_label = candidate.get("owner", "")
        other_label = candidate.get("other", "")
        url = candidate.get("url", "")
        if owner_label not in sessions or other_label not in sessions:
            continue
        different, reason = identities.distinguish(owner_label, other_label)
        if not different:
            results.append(
                {
                    "verdict": "rejected",
                    "url": url,
                    "reason": f"accounts are not provably different: {reason}",
                }
            )
            continue
        results.append(
            await compare_object_access(
                sessions[owner_label], sessions[other_label], url, budget=budget
            )
        )
    return results


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def owned_object_candidates(
    identity: Identity, *, template: str, other: str
) -> list[dict[str, str]]:
    """Build comparison candidates from an owner's own ids."""
    return [
        {"owner": identity.label, "other": other, "url": template.replace("{id}", str(item))}
        for item in identity.owned[:MAX_NON_OWNED_PROBES]
    ]


def _to_probe(response: Any, url: str) -> ProbeResponse:
    content = response.content if hasattr(response, "content") else b""
    headers = {key: value for key, value in getattr(response, "headers", {}).items()}
    return ProbeResponse(
        url=str(getattr(response, "url", url)),
        status=int(getattr(response, "status_code", 0)),
        headers=headers,
        text=content[:256 * 1024].decode("utf-8", "replace"),
        body_hash=hashlib.sha256(content).hexdigest() if content else "",
    )


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def dumps(identity: Identity) -> str:
    return json.dumps(identity.to_dict(), sort_keys=True)


_ = SessionError  # re-exported for callers that catch both
