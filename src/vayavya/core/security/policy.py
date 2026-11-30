"""Policy engine: deterministic authorisation of tool calls.

A model asking to run something is a *proposal*, not a decision. This module is
the part that decides. It never calls a model, never uses heuristics, and never
guesses: the same inputs always produce the same decision, which is what makes
the system's behaviour reviewable and the audit trail meaningful.

Rules are ordered and the first match wins, so an operator can read the policy
file top to bottom and know exactly what the agent is allowed to do.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from ..kernel.types import Risk, ToolCallBlock, risk_from_str
from .scope import Scope


class Action(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(slots=True)
class Decision:
    action: Action
    reason: str
    rule: str = ""

    @property
    def allowed(self) -> bool:
        return self.action is Action.ALLOW

    @property
    def needs_approval(self) -> bool:
        return self.action is Action.REQUIRE_APPROVAL

    @property
    def denied(self) -> bool:
        return self.action is Action.DENY

    def describe(self) -> str:
        return f"{self.action.value} ({self.rule}: {self.reason})"


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Rule:
    """One policy rule.

    A rule matches on tool name (glob), risk level, and argument patterns. All
    specified conditions must match; unspecified conditions are ignored.
    """

    name: str
    action: Action
    tools: list[str] = field(default_factory=list)           # glob patterns
    risk_at_least: Risk | None = None
    risk_at_most: Risk | None = None
    arg_patterns: dict[str, str] = field(default_factory=dict)  # field -> regex
    reason: str = ""

    def matches(self, call: ToolCallBlock, risk: Risk) -> bool:
        if self.tools and not any(
            fnmatch.fnmatch(call.name, pattern) for pattern in self.tools
        ):
            return False

        if self.risk_at_least is not None and risk.rank < self.risk_at_least.rank:
            return False
        if self.risk_at_most is not None and risk.rank > self.risk_at_most.rank:
            return False

        for key, pattern in self.arg_patterns.items():
            value = call.arguments.get(key)
            if value is None:
                return False
            if not re.search(pattern, str(value)):
                return False

        return True

    @property
    def is_catch_all(self) -> bool:
        """A rule with no conditions matches every call.

        These are terminal decisions (the final default-deny) and must only be
        consulted once nothing more specific applies. Without this distinction a
        bare deny rule would shadow every allow rule in the list.
        """
        return not (self.tools or self.risk_at_least or self.risk_at_most or self.arg_patterns)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Rule:
        return cls(
            name=raw.get("name", "unnamed"),
            action=Action(raw.get("action", "deny")),
            tools=[str(x) for x in _as_list(raw.get("tools"))],
            risk_at_least=(
                risk_from_str(str(raw["risk_at_least"]))
                if raw.get("risk_at_least")
                else None
            ),
            risk_at_most=(
                risk_from_str(str(raw["risk_at_most"]))
                if raw.get("risk_at_most")
                else None
            ),
            arg_patterns={
                str(k): str(v) for k, v in (raw.get("arg_patterns") or {}).items()
            },
            reason=raw.get("reason", ""),
        )


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


# --------------------------------------------------------------------------- #
# Default policy
# --------------------------------------------------------------------------- #


DEFAULT_RULES: list[Rule] = [
    # Destructive actions always need a human. No configuration overrides this
    # ordering because it is first.
    Rule(
        name="destructive-needs-human",
        action=Action.REQUIRE_APPROVAL,
        risk_at_least=Risk.DESTRUCTIVE,
        reason="destructive actions require operator authorisation",
    ),
    Rule(
        name="intrusive-needs-human",
        action=Action.REQUIRE_APPROVAL,
        risk_at_least=Risk.INTRUSIVE,
        reason="intrusive actions require operator authorisation",
    ),
    # Never read credentials or private keys, even inside an authorised path.
    Rule(
        name="deny-secret-paths",
        action=Action.DENY,
        tools=["fs_*", "shell_exec"],
        arg_patterns={
            "path": r"(?i)(\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.gnupg|"
                    r"\.env$|\.pem$|\.p12$|\.pfx$|shadow$|\.kdbx$)"
        },
        reason="access to credential material is never permitted",
    ),
    # Block obviously destructive shell patterns outright rather than asking.
    Rule(
        name="deny-destructive-shell",
        action=Action.DENY,
        tools=["shell_exec"],
        arg_patterns={
            "command": r"(?i)(rm\s+-rf\s+/(\s|$)|:\(\)\{|mkfs\.|dd\s+if=.*of=/dev/)"
        },
        reason="destructive filesystem operations are blocked unconditionally",
    ),
    Rule(
        name="allow-safe-reads",
        action=Action.ALLOW,
        risk_at_most=Risk.ACTIVE_SAFE,
        reason="passive and authorised-network actions proceed",
    ),
    # Anything unmatched is denied. Default-deny is the only safe default.
    Rule(
        name="default-deny",
        action=Action.DENY,
        reason="no matching allow rule",
    ),
]


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #


class PolicyEngine:
    """Evaluates tool calls against ordered rules plus the engagement scope."""

    def __init__(
        self,
        rules: list[Rule] | None = None,
        *,
        scope: Scope | None = None,
        dry_run: bool = False,
    ) -> None:
        self.rules = rules if rules is not None else list(DEFAULT_RULES)
        self.scope = scope
        self.dry_run = dry_run

    @classmethod
    def from_yaml(
        cls, path: str | Path, *, scope: Scope | None = None, dry_run: bool = False
    ) -> PolicyEngine:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        rules_raw = raw.get("rules") if isinstance(raw, dict) else None
        rules = (
            [Rule.from_dict(r) for r in rules_raw]
            if rules_raw
            else list(DEFAULT_RULES)
        )
        # Always terminate with a default deny, even if the file omits it.
        if not any(r.action is Action.DENY and not r.tools for r in rules[-1:]):
            rules.append(Rule.from_dict({"name": "default-deny", "action": "deny"}))
        return cls(rules, scope=scope, dry_run=dry_run)

    @classmethod
    def default(cls, *, scope: Scope | None = None) -> PolicyEngine:
        return cls(list(DEFAULT_RULES), scope=scope)

    # -- evaluation -------------------------------------------------------- #

    def evaluate(
        self,
        call: ToolCallBlock,
        *,
        risk: Risk,
        targets: list[Any] | None = None,
    ) -> Decision:
        """Decide whether `call` may run.

        Precedence, highest first:

        1. **Unconditional rule denials.** Rules listed before any allow rule
           (credential access, destructive shell) win over everything, including
           scope. Denying is always safe, so this order is correct even when it
           reports a narrower reason than another applicable refusal.
        2. **Scope validity and target authorisation.** A hard boundary: an
           action outside the authorised engagement cannot be permitted by any
           allow rule.
        3. **Scope risk ceiling.** An absolute cap on how far this engagement may
           go at all. Approval does not override it — raising the ceiling is a
           scope change, deliberately a human editing the engagement document.
        4. **Rule decision** (allow, or require approval).

        Note the asymmetry: scope *denials* are checked before rules resolve to
        allow, but scope is not consulted when a rule already denies, because a
        denial is the safe outcome either way and the rule reports the sharper
        reason.
        """
        # -- 1. unconditional denials from the rule list ------------------- #
        # Catch-all denials are skipped here: they are the terminal fallback and
        # must not shadow the allow rules below.
        for rule in self.rules:
            if rule.action is not Action.DENY or rule.is_catch_all:
                continue
            if rule.matches(call, risk):
                return Decision(
                    Action.DENY,
                    rule.reason or f"matched rule {rule.name}",
                    rule=rule.name,
                )

        # -- 2. scope: validity and targets -------------------------------- #
        if self.scope is not None:
            try:
                self.scope.check_time()
                for target in targets or []:
                    self.scope.check_target(target)
            except Exception as exc:  # ScopeViolation by contract
                return Decision(
                    Action.DENY,
                    str(exc),
                    rule=getattr(exc, "rule", "scope") or "scope",
                )

            # -- 3. scope risk ceiling ------------------------------------- #
            try:
                self.scope.check_risk(risk)
            except Exception as exc:
                return Decision(
                    Action.DENY,
                    str(exc),
                    rule=getattr(exc, "rule", "scope") or "scope",
                )

        # -- 4. the remaining (allow / approval) rules --------------------- #
        for rule in self.rules:
            if rule.action is Action.DENY:
                continue
            if rule.matches(call, risk):
                return Decision(
                    rule.action,
                    rule.reason or f"matched rule {rule.name}",
                    rule=rule.name,
                )

        return Decision(Action.DENY, "no matching allow rule", rule="default-deny")

    # -- introspection ----------------------------------------------------- #

    def describe(self) -> str:
        lines = [f"policy: {len(self.rules)} rules"]
        if self.scope:
            lines.append(f"scope: {self.scope.describe()}")
        if self.dry_run:
            lines.append("dry-run: enabled (actions recorded, not executed)")
        return "\n".join(lines)
