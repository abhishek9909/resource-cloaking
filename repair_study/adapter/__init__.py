"""Study adapter: mini-SWE-agent + OpenRouter on the vendored CVE-Bench repair tasks.

Implements milestone 4 of ``docs/identifier-mutation-repair/PROTOCOL.md``:
adapt mini-SWE-agent with isolated patch capture and raw/delivered-content
logging, keeping provider, native-refusal, gate, and infrastructure outcomes
distinct.  No code in this package calls a model API unless a live run is
explicitly requested; ``--dry-run`` uses a deterministic scripted model.

See ``repair_study/adapter/README.md`` for usage and artifact schemas, and
``docs/identifier-mutation-repair/MUTATION-ENGINE.md`` for the mutation-engine
contract that produces the variant manifests consumed here.
"""

__all__ = ["__version__"]

__version__ = "0.1.0"
