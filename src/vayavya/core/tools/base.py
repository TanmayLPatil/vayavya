"""Tool contract.

Every tool declares two things the security layer needs *before* execution:

1. `risk`     — how dangerous it is, which drives the approval threshold.
2. `targets()` — what it intends to touch, which the scope engine authorises.

A tool that cannot declare its targets cannot run while a scope is active. This
is what makes enforcement work for tools written later, by other people, without
modifying the kernel — the security property is in the contract, not in a list
of known-good tools.

Schema validation lives here too, so a malformed model request becomes a clear,
recoverable error the model can correct rather than a crash.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

from ..kernel.errors import ToolValidationError
from ..kernel.types import Risk, Target, ToolResult, ToolSpec


class ToolContext(Protocol):
    """Execution context handed to every tool.

    Carries the allow-listed environment so a tool never reaches around the
    policy layer for configuration. `scope` is exposed so a tool performing a
    multi-step operation (following redirects, resolving a name to several
    addresses) can re-authorise each step *during* execution. Pre-execution
    target checking alone cannot cover those cases.
    """

    workdir: Any
    dry_run: bool
    timeout: float
    scope: Any


@dataclass(slots=True)
class SimpleContext:
    """Default context implementation."""

    workdir: Any = None
    dry_run: bool = False
    timeout: float = 60.0
    scope: Any = None

    def authorise(self, target: Target) -> None:
        """Re-check a target mid-execution. Raises ScopeViolation.

        This is the check a tool calls *after* the policy gate has already
        approved it — typically for a redirect hop that was not known when the
        call was declared. It must therefore enforce the whole scope contract,
        not just target membership.

        Checking targets alone left a real gap: a redirect arriving after the
        engagement's `valid_until` passed would be followed, because validity was
        only ever checked once at the start of the call. Narrow, but the whole
        point of a validity window is that it holds for the entire engagement.
        """
        if self.scope is None:
            return
        self.scope.check_time()
        self.scope.check_target(target)


class Tool(abc.ABC):
    """Base class for all tools."""

    #: Unique tool name exposed to the model. Use snake_case, verb-first.
    name: str = ""

    #: Model-facing description. Must state what the tool does *and* when not
    #: to use it, since that is what prevents most misuse.
    description: str = ""

    #: JSON Schema for arguments.
    input_schema: dict[str, Any] = {}

    #: Risk classification, used by the policy engine.
    risk: Risk = Risk.ACTIVE_SAFE

    #: Whether this tool is safe to run concurrently with others.
    parallel_safe: bool = True

    # -- required ---------------------------------------------------------- #

    @abc.abstractmethod
    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        """Execute the tool. Must not raise for expected failures; return an
        error ToolResult instead so the model can recover."""
        raise NotImplementedError

    def targets(self, args: dict[str, Any]) -> list[Target]:
        """Declare what this call touches, for scope authorisation.

        Returning an empty list means "touches nothing external". A tool that
        touches something it does not declare is a security bug by definition.
        """
        return []

    # -- provided ---------------------------------------------------------- #

    def validate(self, args: dict[str, Any]) -> dict[str, Any]:
        """Validate arguments against the schema.

        Implements the JSON Schema subset that actually matters for tool
        calling: types, required, enums, and nested objects. Not a full
        validator — a full one would be a dependency for marginal benefit, and
        per-tool coercion logic is better expressed in `run()`.
        """
        if not isinstance(args, dict):
            raise ToolValidationError(
                f"{self.name}: arguments must be an object, got {type(args).__name__}"
            )

        schema = self.input_schema or {}
        required = schema.get("required", [])
        missing = [key for key in required if key not in args]
        if missing:
            raise ToolValidationError(
                f"{self.name}: missing required argument(s): {', '.join(missing)}"
            )

        properties = schema.get("properties", {})
        cleaned: dict[str, Any] = {}
        for key, value in args.items():
            spec = properties.get(key)
            if spec is None:
                # Unknown keys are dropped rather than passed through, so a
                # model cannot smuggle extra parameters past the schema.
                continue
            cleaned[key] = self._coerce(key, value, spec)

        # Apply defaults for absent optional arguments.
        for key, spec in properties.items():
            if key not in cleaned and "default" in spec:
                cleaned[key] = spec["default"]

        return cleaned

    def _coerce(self, key: str, value: Any, spec: dict[str, Any]) -> Any:
        expected = spec.get("type")

        if "enum" in spec and value not in spec["enum"]:
            raise ToolValidationError(
                f"{self.name}: {key} must be one of {spec['enum']}, got {value!r}"
            )

        if expected == "string":
            if not isinstance(value, str):
                if isinstance(value, (int, float, bool)):
                    return str(value)
                raise ToolValidationError(f"{self.name}: {key} must be a string")
            return value

        if expected == "integer":
            if isinstance(value, bool):
                raise ToolValidationError(f"{self.name}: {key} must be an integer")
            if isinstance(value, int):
                return value
            if isinstance(value, float) and value.is_integer():
                return int(value)
            if isinstance(value, str) and value.strip().lstrip("-").isdigit():
                return int(value)
            raise ToolValidationError(f"{self.name}: {key} must be an integer")

        if expected == "number":
            if isinstance(value, bool):
                raise ToolValidationError(f"{self.name}: {key} must be a number")
            if isinstance(value, (int, float)):
                return float(value)
            raise ToolValidationError(f"{self.name}: {key} must be a number")

        if expected == "boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"true", "yes", "1"}:
                    return True
                if lowered in {"false", "no", "0"}:
                    return False
            raise ToolValidationError(f"{self.name}: {key} must be a boolean")

        if expected == "array":
            if not isinstance(value, (list, tuple)):
                raise ToolValidationError(f"{self.name}: {key} must be an array")
            item_spec = spec.get("items")
            if item_spec:
                return [self._coerce(f"{key}[]", item, item_spec) for item in value]
            return list(value)

        if expected == "object":
            if not isinstance(value, dict):
                raise ToolValidationError(f"{self.name}: {key} must be an object")
            return value

        return value

    def spec(self) -> ToolSpec:
        return ToolSpec(self.name, self.description, self.input_schema)

    def __repr__(self) -> str:
        return f"<Tool {self.name} risk={self.risk.value}>"


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


class ToolRegistry:
    """Name → Tool lookup with bundle loading.

    Bundles let a persona pull in exactly the tools it needs, which is how a
    recon persona avoids carrying exploitation capability it will never use.
    """

    def __init__(self, tools: Sequence[Tool] | None = None) -> None:
        self._tools: dict[str, Tool] = {}
        for tool in tools or []:
            self.add(tool)

    def add(self, tool: Tool) -> None:
        if not tool.name:
            raise ValueError(f"{type(tool).__name__} has no name")
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool name: {tool.name}")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool:
        from ..kernel.errors import ToolNotFound

        try:
            return self._tools[name]
        except KeyError:
            raise ToolNotFound(f"unknown tool: {name}") from None

    def has(self, name: str) -> bool:
        return name in self._tools

    def specs(self, only: Sequence[str] | None = None) -> list[ToolSpec]:
        if only is None:
            return [t.spec() for t in self._tools.values()]
        out = []
        for name in only:
            if name in self._tools:
                out.append(self._tools[name].spec())
        return out

    def subset(self, names: Sequence[str]) -> ToolRegistry:
        return ToolRegistry([self._tools[n] for n in names if n in self._tools])

    def names(self) -> list[str]:
        return sorted(self._tools)

    def __len__(self) -> int:
        return len(self._tools)

    def __iter__(self):
        return iter(self._tools.values())
