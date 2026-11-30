"""Vayavya: a harness-agnostic, LLM-agnostic bug bounty engine.

The deterministic core lives in :mod:`vayavya.core` (vendored, see
``core/VENDORED.md``). Everything in this package above ``core`` is Vayavya's own:
programme ingestion, the campaign and coverage engine, capability packs, agent
backends, skill exporters, and the web console.
"""

__version__ = "0.1.0"
