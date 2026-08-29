"""Threat-X -- AI-based detection of cyber threats in unidirectional IP traffic.

SIH 26145 · NTRO · Theme: Blockchain & Cybersecurity.

The enclave observes passively and can never reach back across the tap. See
docs/NO_RETURN_PATH.md for how that constraint is enforced rather than merely
asserted.
"""

__version__ = "0.1.0"

#: Bumped whenever anything in threatx.contracts changes shape. CI diffs the
#: exported schemas against this.
CONTRACTS_VERSION = "1.0.0"

#: Stamped into every alert so a verdict can be tied to the exact extractor.
FEATURE_EXTRACTOR_VERSION = "0.1.0"
