"""DNSSEC NSEC interval and denial of existence proofs.

Names are compared in DNSSEC canonical order: labels from the root towards
the leaf, lowercased, as unsigned octet strings.  The trailing root dot does
not participate in the comparison.  An NSEC owner covers the names strictly
between the owner and the next name; an owner equal to its next name is an
empty interval that covers nothing, and a next name preceding the owner
wraps around the start of the zone.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Dict, Optional, Sequence as _Sequence, Tuple

MALFORMED = "nsec-malformed"
EXISTS = "nsec-exists"
INCOMPLETE = "nsec-incomplete"
WILDCARD_PROOF = "nsec-wildcard-proof"
NSEC3_MIXED = "nsec-nsec3-mixed"

_Key = Tuple[bytes, ...]


def _canonical_key(name: Any) -> Optional[_Key]:
    """Return the canonical-order key for a name.

    Labels are ordered root-first, lowercased and encoded as octet strings.
    The root ``.`` yields the empty tuple; ``None`` is returned for names
    that are not valid presentation-form strings.
    """
    if not isinstance(name, str):
        return None
    text = name.strip()
    if text == "":
        return None
    if text == ".":
        return ()
    if text.endswith("."):
        text = text[:-1]
    labels = text.split(".")
    if any(label == "" for label in labels):
        return None
    return tuple(label.lower().encode("utf-8") for label in reversed(labels))


def parse_nsec(rdata: str) -> Dict[str, Any]:
    """Parse NSEC RDATA into the next name and the type bitmap.

    The RDATA is presented as ``"next-name type1 type2 ..."``; type tokens
    are whitespace separated, upper-cased and de-duplicated while keeping
    first-seen order.  Malformed RDATA raises ``ValueError`` carrying the
    ``nsec-malformed`` code.
    """
    if not isinstance(rdata, str):
        raise ValueError(MALFORMED)
    tokens = rdata.split()
    if not tokens:
        raise ValueError(MALFORMED)
    if _canonical_key(tokens[0]) is None:
        raise ValueError(MALFORMED)
    types = []
    seen = set()
    for token in tokens[1:]:
        upper = token.upper()
        if upper not in seen:
            seen.add(upper)
            types.append(upper)
    return {"next": tokens[0], "types": types}


def _covers_keys(owner_key: _Key, next_key: _Key, target_key: _Key) -> bool:
    """Strict interval membership on canonical keys."""
    if owner_key == next_key:
        # Empty interval covers no name.
        return False
    if owner_key < next_key:
        return owner_key < target_key < next_key
    # Wrap-around interval: greater than owner or less than next.
    return target_key > owner_key or target_key < next_key


def covers(nsec: Mapping[str, Any], name: str) -> bool:
    """Return whether ``name`` falls strictly inside the NSEC interval.

    Both endpoints are excluded; comparison is independent of the letter
    case used to spell the names.  Unparseable input never covers.
    """
    if not isinstance(nsec, Mapping):
        return False
    owner_key = _canonical_key(nsec.get("owner"))
    next_key = _canonical_key(nsec.get("next"))
    target_key = _canonical_key(name)
    if owner_key is None or next_key is None or target_key is None:
        return False
    return _covers_keys(owner_key, next_key, target_key)


def _type_set(record: Mapping[str, Any]) -> set:
    return {str(item).upper() for item in record.get("types", []) or []}


def _error(code: str) -> Dict[str, Any]:
    # Only the fixed code is ever surfaced; no owner, next name or zone
    # content is allowed to leak into error messages.
    return {"ok": False, "status": "ERROR", "error": code}


def _valid_type_bitmap(value: Any) -> bool:
    if value is None:
        return True
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes))


def verify_denial(
    qname: str,
    qtype: str,
    nsecs: _Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Classify the denial proof for ``qname``/``qtype``."""
    question_key = _canonical_key(qname)
    if question_key is None:
        return _error(MALFORMED)
    if not isinstance(qtype, str) or not qtype.strip():
        return _error(MALFORMED)
    wanted_type = qtype.strip().upper()

    if nsecs is None:
        records = []
    elif isinstance(nsecs, (str, bytes)) or not isinstance(nsecs, Sequence):
        return _error(MALFORMED)
    else:
        records = list(nsecs)

    for record in records:
        if not isinstance(record, Mapping):
            return _error(MALFORMED)

    # NSEC3 records must never be mixed into an NSEC proof set.
    for record in records:
        kind = record.get("kind")
        if isinstance(kind, str) and kind.upper() == "NSEC3":
            return _error(NSEC3_MIXED)

    parsed = []
    for record in records:
        owner_key = _canonical_key(record.get("owner"))
        next_key = _canonical_key(record.get("next"))
        if owner_key is None or next_key is None:
            return _error(MALFORMED)
        if not _valid_type_bitmap(record.get("types")):
            return _error(MALFORMED)
        parsed.append((record, owner_key, next_key))

    # An exact owner match decides between an existing name and NODATA.
    # The match is made on canonical keys, so letter case is irrelevant.
    for record, owner_key, _ in parsed:
        if owner_key == question_key:
            if wanted_type in _type_set(record):
                return _error(EXISTS)
            return {"ok": True, "status": "NODATA", "error": None}

    # Otherwise an interval must cover the query name; a broken chain is
    # an incomplete proof, never an implicit NXDOMAIN.
    if not any(
        _covers_keys(owner_key, next_key, question_key)
        for _, owner_key, next_key in parsed
    ):
        return _error(INCOMPLETE)

    # NXDOMAIN additionally needs proof that the wildcard directly under the
    # query name's parent does not exist, i.e. is itself interval-covered.
    wildcard_key = question_key[:-1] + (b"*",)
    if not any(
        _covers_keys(owner_key, next_key, wildcard_key)
        for _, owner_key, next_key in parsed
    ):
        return _error(WILDCARD_PROOF)

    return {"ok": True, "status": "NXDOMAIN", "error": None}


def check_zone_order(names: _Sequence[str]) -> bool:
    """Return whether names are strictly increasing in canonical order."""
    if names is None:
        return True
    if isinstance(names, (str, bytes)) or not isinstance(names, Sequence):
        return False
    previous: Optional[_Key] = None
    for name in names:
        key = _canonical_key(name)
        if key is None:
            return False
        if previous is not None and key <= previous:
            return False
        previous = key
    return True


def batch_verify(
    items: _Sequence[Mapping[str, Any]],
) -> Dict[int, Dict[str, Any]]:
    """Verify several independent denial proofs.

    Each item is verified against only its own NSEC set: proof intervals
    never carry over from one item to the next.
    """
    results: Dict[int, Dict[str, Any]] = {}
    if items is None or isinstance(items, (str, bytes)) or not isinstance(
        items, Sequence
    ):
        return results
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            results[index] = _error(MALFORMED)
            continue
        results[index] = verify_denial(
            item.get("qname"),
            item.get("qtype"),
            item.get("nsecs") or [],
        )
    return results
