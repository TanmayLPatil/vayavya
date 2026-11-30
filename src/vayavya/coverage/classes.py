"""Vulnerability class catalogue and applicability rules.

The coverage engine's central claim is that "100 % of the matrix was tested" is a
*computed* fact. That requires the matrix to be derived rather than asserted, which
requires two things to be data:

* the classes worth testing;
* the rule that decides whether a class is even applicable to an endpoint.

The second is what stops a report from claiming SQL-injection coverage on a
`GET /health` endpoint with no parameters. Inapplicable cells are not skipped
work — they are cells that do not exist, and the difference matters when a reader
asks why a class was not tested.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True, slots=True)
class VulnClass:
    """One testable vulnerability class."""

    id: str
    name: str
    #: Which HTTP methods the class can apply to ("*" = any).
    methods: tuple[str, ...] = ("*",)
    #: Does the endpoint need at least one parameter (query/body/route)?
    needs_params: bool = False
    #: Does the class need two authenticated identities?
    needs_two_accounts: bool = False
    #: Does the class need an authenticated session?
    needs_auth: bool = False
    #: Expected impact band, used to order the matrix by value per request.
    severity_hint: str = "medium"
    #: A deterministic checker exists for this class? `False` means the cell
    #: requires agent judgement and must not be marked dead by a scanner alone.
    deterministic: bool = False

    def applies_to(self, *, method: str, param_count: int, auth: bool) -> bool:
        if self.methods != ("*",) and method.upper() not in self.methods:
            return False
        if self.needs_params and param_count == 0:
            return False
        if self.needs_auth and not auth:
            return False
        # A two-account class is applicable to authenticated surface only.
        if self.needs_two_accounts and not auth:
            return False
        return True


#: Deliberately explicit rather than generated: a class is added when there is a
#: checker or a documented playbook behind it, not because a list looked short.
CLASSES: tuple[VulnClass, ...] = (
    # -- transport and headers (deterministic) ---------------------------- #
    VulnClass("headers", "Missing security headers", severity_hint="info", deterministic=True),
    VulnClass("cors", "Permissive CORS", severity_hint="medium", deterministic=True),
    VulnClass("cookies", "Insecure cookie attributes", severity_hint="low", deterministic=True),
    VulnClass("tls", "TLS configuration", severity_hint="low", deterministic=True),
    VulnClass("httpx", "HTTP method handling", methods=("OPTIONS", "TRACE"), severity_hint="low",
              deterministic=True),
    VulnClass("redirect", "Open redirect", needs_params=True, severity_hint="medium",
              deterministic=True),
    VulnClass("hostheader", "Host header injection", needs_params=False,
              severity_hint="medium", deterministic=True),
    # -- content (deterministic) ------------------------------------------ #
    VulnClass("secrets", "Secrets in client assets", severity_hint="medium",
              deterministic=False),
    VulnClass("jssink", "DOM sink from attacker-controlled source", severity_hint="medium",
              deterministic=False),
    VulnClass("openapi", "Exposed API documentation", severity_hint="low", deterministic=False),
    VulnClass("debugpage", "Exposed debug or admin surface", severity_hint="medium",
              deterministic=False),
    # -- injection (checker + judgement) ---------------------------------- #
    VulnClass("xss", "Reflected or stored cross-site scripting", needs_params=True,
              severity_hint="high", deterministic=True),
    VulnClass("sqli", "SQL injection", needs_params=True, severity_hint="critical",
              deterministic=True),
    VulnClass("ssti", "Server-side template injection", needs_params=True,
              severity_hint="high", deterministic=True),
    VulnClass("ssrf", "Server-side request forgery", needs_params=True,
              severity_hint="high", deterministic=True),
    VulnClass("lfi", "Path traversal / local file inclusion", needs_params=True,
              severity_hint="high", deterministic=True),
    VulnClass("crlf", "CRLF / response splitting", needs_params=True, severity_hint="medium",
              deterministic=True),
    # -- access control (needs identity) ---------------------------------- #
    VulnClass("idor", "Insecure direct object reference", methods=("GET", "POST", "PUT", "PATCH",
                                                                  "DELETE"),
              needs_params=True, needs_auth=True, needs_two_accounts=True,
              severity_hint="critical"),
    VulnClass("authz", "Missing or broken authorisation", needs_auth=True,
              severity_hint="high"),
    VulnClass("massassign", "Mass assignment", methods=("POST", "PUT", "PATCH"),
              needs_params=True, needs_auth=True, severity_hint="high"),
    VulnClass("csrf", "Cross-site request forgery", methods=("POST", "PUT", "PATCH", "DELETE"),
              needs_auth=True, severity_hint="medium"),
    # -- logic (agent-only) ----------------------------------------------- #
    VulnClass("logic", "Business logic flaw", severity_hint="high"),
    VulnClass("ratelimit", "Broken rate limiting", methods=("POST",), severity_hint="low"),
    VulnClass("upload", "Unrestricted file upload", methods=("POST", "PUT"), needs_params=True,
              needs_auth=True, severity_hint="high"),
    VulnClass("graphql", "GraphQL introspection / authorisation", methods=("POST", "GET"),
              severity_hint="medium"),
    VulnClass("cache", "Web cache poisoning / deception", severity_hint="medium"),
    VulnClass("smuggling", "HTTP request smuggling", severity_hint="high"),
)


_BY_ID = {vuln_class.id: vuln_class for vuln_class in CLASSES}


def get(class_id: str) -> VulnClass | None:
    return _BY_ID.get(class_id)


def all_classes() -> tuple[VulnClass, ...]:
    return CLASSES


def applicable_classes(
    *,
    method: str,
    param_count: int,
    auth: bool,
    hints: Iterable[str] = (),
) -> list[VulnClass]:
    """Classes that make sense for one endpoint shape.

    `hints` lets a detector add a class the generic rules would miss (a GraphQL
    endpoint, a session cookie on a login form). A hint can only *add* a class,
    never remove one, so a detector bug cannot silently shrink coverage.
    """
    hinted = set(hints)
    selected = []
    for vuln_class in CLASSES:
        if vuln_class.applies_to(method=method, param_count=param_count, auth=auth):
            selected.append(vuln_class)
        elif vuln_class.id in hinted:
            selected.append(vuln_class)
    return selected


def deterministic_classes() -> list[VulnClass]:
    return [vuln_class for vuln_class in CLASSES if vuln_class.deterministic]
