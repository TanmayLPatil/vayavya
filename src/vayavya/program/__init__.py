"""Programme layer: brief parsing, scope generation, and attestation."""

from .brief import BriefParse, classify_asset, parse_brief
from .files import load_program, program_from_brief, save_program, scope_to_dict, write_scope
from .models import (
    AUTOMATION_MODES,
    PLATFORMS,
    Attestation,
    Program,
    ProgramScope,
    RateLimits,
)

__all__ = [
    "AUTOMATION_MODES",
    "PLATFORMS",
    "Attestation",
    "BriefParse",
    "Program",
    "ProgramScope",
    "RateLimits",
    "classify_asset",
    "load_program",
    "parse_brief",
    "program_from_brief",
    "save_program",
    "scope_to_dict",
    "write_scope",
]
