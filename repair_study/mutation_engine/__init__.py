"""Deterministic identifier-rename engine for the CVE repair study.

Contract: ``docs/identifier-mutation-repair/MUTATION-ENGINE.md``.
The engine renames identifiers only. It never changes program behavior,
comments, strings, prompts, tests, or task metadata.
"""

__all__ = ["__version__", "ENGINE_NAME"]

__version__ = "0.1.0"
ENGINE_NAME = "repair_study.mutation_engine"
