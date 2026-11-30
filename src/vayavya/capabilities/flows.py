"""Declarative flows: create the objects you are about to test.

The field report was blunt: agents "fail to create forms, posts etc." Without the
ability to create an object, an IDOR test has nothing to compare, and the agent
falls back to guessing at ids it does not own — which proves nothing.

A flow is data, not code:

    steps:
      - name: form
        method: GET
        url: https://app/acme/items/new
        extract: {token: 'name="csrf_token" value="([^"]+)"'}
      - name: create
        method: POST
        url: https://app/acme/items
        data: {name: "vayavya-{{uuid}}", csrf_token: "{{token}}"}
        extract: {item_id: 'json:id'}
        expect_status: [200, 201]

Why declarative: a flow that is data can be reviewed, replayed against a second
account, stored as evidence, and re-run when a form changes. A flow that is
free-form tool calls executed by a model cannot be any of those things, and cannot
be audited after the fact.

Every step is executed through an authenticated session, so scope checks and rate
limits apply exactly as they do to any other request.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from ..campaign.workspace import Workspace
from .session import HttpSession, SessionError

PLACEHOLDER = re.compile(r"\{\{(?P<name>[A-Za-z0-9_.:-]+)\}\}")


class FlowError(RuntimeError):
    """A flow step failed, or an expectation was not met."""


@dataclass(slots=True)
class Step:
    name: str
    method: str = "GET"
    url: str = ""
    data: dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    #: variable name -> extraction expression. `json:path.to.value` or a regex.
    extract: dict[str, str] = field(default_factory=dict)
    expect_status: list[int] = field(default_factory=list)
    expect_contains: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Step:
        status = raw.get("expect_status")
        if isinstance(status, int):
            statuses = [status]
        elif isinstance(status, list):
            statuses = [int(item) for item in status]
        else:
            statuses = []
        return cls(
            name=str(raw.get("name") or f"step-{time.time_ns()}"),
            method=str(raw.get("method", "GET")).upper(),
            url=str(raw.get("url", "")),
            data={str(k): str(v) for k, v in (raw.get("data") or {}).items()},
            json_body=raw.get("json"),
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            extract={str(k): str(v) for k, v in (raw.get("extract") or {}).items()},
            expect_status=statuses,
            expect_contains=str(raw.get("expect_contains", "")),
        )


@dataclass(slots=True)
class Flow:
    name: str
    steps: list[Step] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Flow:
        return cls(
            name=str(raw.get("name") or "flow"),
            steps=[Step.from_dict(item) for item in raw.get("steps") or []],
        )

    def validate(self) -> list[str]:
        problems: list[str] = []
        if not self.steps:
            problems.append("flow has no steps")
        for step in self.steps:
            if not step.url:
                problems.append(f"{step.name}: no url")
        return problems


@dataclass(slots=True)
class FlowResult:
    flow: str
    account: str
    ok: bool = False
    variables: dict[str, str] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow": self.flow,
            "account": self.account,
            "ok": self.ok,
            "variables": {k: v for k, v in self.variables.items()},
            "steps": self.steps,
        }


class FlowRunner:
    """Execute a flow against one authenticated session."""

    def __init__(self, workspace: Workspace | None = None) -> None:
        self.workspace = workspace

    async def run(
        self,
        flow: Flow,
        session: HttpSession,
        *,
        variables: dict[str, str] | None = None,
    ) -> FlowResult:
        problems = flow.validate()
        if problems:
            raise FlowError("; ".join(problems))

        values: dict[str, str] = dict(variables or {})
        result = FlowResult(
            flow=flow.name, account=session.account.label, variables=values
        )

        for step in flow.steps:
            url = _substitute(step.url, values)
            data = {k: _substitute(v, values) for k, v in step.data.items()}
            headers = {k: _substitute(v, values) for k, v in step.headers.items()}
            body = (
                json.loads(_substitute(json.dumps(step.json_body), values))
                if step.json_body is not None
                else None
            )

            try:
                response = await session.request(
                    step.method,
                    url,
                    data=data or None,
                    json=body,
                    headers=headers or None,
                )
            except Exception as exc:  # noqa: BLE001 - scope and transport both count
                result.steps.append(
                    {"step": step.name, "url": url, "error": f"{type(exc).__name__}: {exc}"}
                )
                raise FlowError(f"{flow.name}/{step.name}: {exc}") from exc

            text = response.text[:200_000]
            record: dict[str, Any] = {
                "step": step.name,
                "method": step.method,
                "url": url,
                "status": response.status_code,
                "extracted": {},
            }

            for variable, expression in step.extract.items():
                value = _extract(text, expression)
                if value is None:
                    record["error"] = f"could not extract {variable!r} via {expression!r}"
                    result.steps.append(record)
                    self._record(result)
                    raise FlowError(
                        f"{flow.name}/{step.name}: extraction failed for {variable!r} "
                        f"({expression!r}); the form probably changed"
                    )
                values[variable] = value
                record["extracted"][variable] = value

            if step.expect_status and response.status_code not in step.expect_status:
                record["error"] = (
                    f"expected status {step.expect_status}, got {response.status_code}"
                )
                result.steps.append(record)
                self._record(result)
                raise FlowError(f"{flow.name}/{step.name}: {record['error']}")
            if step.expect_contains and step.expect_contains not in text:
                record["error"] = f"missing expected text {step.expect_contains!r}"
                result.steps.append(record)
                self._record(result)
                raise FlowError(f"{flow.name}/{step.name}: {record['error']}")

            result.steps.append(record)

        result.ok = True
        self._record(result)
        return result

    def _record(self, result: FlowResult) -> None:
        if self.workspace is None:
            return
        try:
            self.workspace.append_jsonl("raw/flows.jsonl", result.to_dict())
        except Exception:  # noqa: BLE001 - evidence logging must not break a flow
            pass


# --------------------------------------------------------------------------- #
# Substitution and extraction
# --------------------------------------------------------------------------- #


def _substitute(text: str, values: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group("name")
        if name == "uuid":
            return str(uuid.uuid4())
        if name == "now":
            return str(int(time.time()))
        if name.startswith("rand:"):
            digits = int(name.split(":", 1)[1] or 6)
            return str(uuid.uuid4().int)[:digits]
        if name in values:
            return str(values[name])
        # An unknown placeholder stays literal so the failure is visible in the
        # recorded request rather than silently sending an empty string.
        return match.group(0)

    return PLACEHOLDER.sub(replace, text)


def _extract(text: str, expression: str) -> str | None:
    """`json:a.b` reads a JSON path; anything else is a regex with one group."""
    if expression.startswith("json:"):
        path = expression[len("json:") :].split(".")
        try:
            node: Any = json.loads(text)
        except json.JSONDecodeError:
            return None
        for part in path:
            if isinstance(node, list):
                if not part.lstrip("-").isdigit():
                    return None
                index = int(part)
                if index >= len(node):
                    return None
                node = node[index]
            elif isinstance(node, dict):
                if part not in node:
                    return None
                node = node[part]
            else:
                return None
        return None if node is None else str(node)

    match = re.search(expression, text)
    if not match:
        return None
    return match.group(1) if match.groups() else match.group(0)


def flows_from_dicts(raw: list[dict[str, Any]]) -> list[Flow]:
    return [Flow.from_dict(item) for item in raw if isinstance(item, dict)]


_ = SessionError  # exported alongside FlowError for callers that catch both
