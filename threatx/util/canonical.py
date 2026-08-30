"""RFC 8785 JSON canonicalisation, enough of it for our record types.

Two nodes must hash the same alert to the same bytes or the evidence chain means
nothing. Covers dicts, lists, strings, bools, None, ints and finite floats;
NaN and Infinity are rejected rather than serialised into something unverifiable.
"""

from __future__ import annotations

import json
import math
from typing import Any


def _check(obj: Any) -> Any:
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise ValueError("non-finite float cannot be canonicalised")
        # Integral floats serialise without a trailing ".0" under JCS.
        if obj.is_integer() and abs(obj) < 2**53:
            return int(obj)
        return obj
    if isinstance(obj, dict):
        return {str(k): _check(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_check(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 bytes: sorted keys, no insignificant whitespace."""
    return json.dumps(
        _check(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_hash(obj: Any) -> str:
    """Lowercase hex SHA-256 of the canonical form."""
    from hashlib import sha256

    return sha256(canonical_json(obj)).hexdigest()
