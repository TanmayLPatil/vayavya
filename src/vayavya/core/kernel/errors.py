"""Typed error hierarchy.

Every failure the kernel can produce has a type, so callers branch on
structure rather than on message strings. Policy violations in particular are
distinct from execution errors: one means "the system refused", the other means
"the system tried and failed". Those must never be conflated in an audit trail.
"""

from __future__ import annotations


class VayavyaError(Exception):
    """Base class for every error raised by Vayavya."""


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


class ConfigError(VayavyaError):
    """Invalid or missing configuration."""


# --------------------------------------------------------------------------- #
# Providers
# --------------------------------------------------------------------------- #


class ProviderError(VayavyaError):
    """The model provider failed."""


class ProviderAuthError(ProviderError):
    """Missing or rejected credentials."""


class ProviderRateLimitError(ProviderError):
    """Rate limited or quota exhausted."""


class ProviderProtocolError(ProviderError):
    """The provider returned something we could not parse or map."""


class NoProviderAvailable(ProviderError):
    """No configured provider could serve the request."""


# --------------------------------------------------------------------------- #
# Tools
# --------------------------------------------------------------------------- #


class ToolError(VayavyaError):
    """A tool failed in an expected, reportable way."""


class ToolNotFound(ToolError):
    """The model requested a tool that does not exist."""


class ToolValidationError(ToolError):
    """Arguments did not satisfy the tool's JSON schema."""


class ToolTimeout(ToolError):
    """A tool exceeded its execution deadline."""


# --------------------------------------------------------------------------- #
# Security
# --------------------------------------------------------------------------- #


class PolicyViolation(VayavyaError):
    """A policy refused the action.

    Deliberately distinct from ToolError: a refusal is a *successful* outcome
    of the security layer, and must be recorded as such.
    """

    def __init__(self, message: str, *, rule: str = "", call: str = "") -> None:
        super().__init__(message)
        self.rule = rule
        self.call = call


class ScopeViolation(PolicyViolation):
    """A target was outside the authorised rules of engagement."""


class ApprovalDenied(VayavyaError):
    """A human declined to authorise an action that required approval."""


class ApprovalTimeout(VayavyaError):
    """Nobody answered an approval request in time."""


class AuditError(VayavyaError):
    """The audit log could not be written.

    Failures here are fatal by design. A run that cannot be evidenced is a run
    that should not continue.
    """


# --------------------------------------------------------------------------- #
# Loop control
# --------------------------------------------------------------------------- #


class BudgetExhausted(VayavyaError):
    """A turn or token budget was hit."""


class Cancelled(VayavyaError):
    """The operator cancelled the run."""


class DriverError(VayavyaError):
    """An external harness driver failed."""
