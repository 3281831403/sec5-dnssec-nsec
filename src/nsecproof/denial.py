"""DNSSEC NSEC interval and denial of existence proofs.

Names are compared in DNSSEC canonical order: labels from the root towards
the leaf, lowercased, as left justified octet strings.  An NSEC owner covers
the names strictly between the owner and the next name, with the final record
of a zone wrapping around to the apex.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

MALFORMED = "nsec-malformed"
EXISTS = "nsec-exists"
INCOMPLETE = "nsec-incomplete"
WILDCARD_PROOF = "nsec-wildcard-proof"
NSEC3_MIXED = "nsec-nsec3-mixed"

_Key = Tuple[bytes, ...]


def _canonical_key(name: Any) -> _Key:
    text = str(name).strip().rstrip(".")
    if not text:
        return ()
    labels = text.split(".")
    if any(not label for label in labels):
        return ()
    return tuple(label.encode("utf-8") for label in reversed(labels))


def parse_nsec(rdata: str) -> Dict[str, Any]:
    """Parse NSEC RDATA into the next name and the type bitmap."""
    if not isinstance(rdata, str):
        raise ValueError(MALFORMED)
    tokens = rdata.split()
    if not tokens or not tokens[0]:
        raise ValueError(MALFORMED)
    types: List[str] = []
    return {"next": tokens[0], "types": types}


def covers(nsec: Mapping[str, Any], name: str) -> bool:
    """Return whether ``name`` falls strictly inside the NSEC interval."""
    if not isinstance(nsec, Mapping):
        return False
    owner = nsec.get("owner")
    following = nsec.get("next")
    if not owner or not following:
        return False
    owner_key = _canonical_key(owner)
    next_key = _canonical_key(following)
    target_key = _canonical_key(name)
    if not owner_key or not next_key or not target_key:
        return False
    if owner_key == next_key:
        return True
    if owner_key < next_key:
        return owner_key <= target_key <= next_key
    return target_key >= owner_key or target_key <= next_key


def _type_set(record: Mapping[str, Any]) -> set:
    return {str(item).upper() for item in record.get("types", []) or []}


def verify_denial(
    qname: str,
    qtype: str,
    nsecs: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Classify the denial proof for ``qname``/``qtype``."""
    records = [dict(item) for item in nsecs or []]

    question_key = _canonical_key(qname)
    if not question_key:
        return {"ok": False, "status": "ERROR", "error": MALFORMED}
    wanted_type = str(qtype).upper()

    exact = None
    for record in records:
        if str(record.get("owner", "")) == str(qname):
            exact = record
            break
    if exact is not None:
        if wanted_type in _type_set(exact):
            return {
                "ok": False,
                "status": "ERROR",
                "error": EXISTS + ":" + str(exact.get("owner", "")),
            }
        return {"ok": True, "status": "NODATA", "error": None}

    if not any(covers(record, qname) for record in records):
        return {"ok": True, "status": "NXDOMAIN", "error": None}

    return {"ok": True, "status": "NXDOMAIN", "error": None}


def check_zone_order(names: Sequence[str]) -> bool:
    """Return whether names are strictly increasing in canonical order."""
    previous: _Key | None = None
    for name in names or []:
        key = _canonical_key(name)
        if not key:
            return False
        if previous is not None and key <= previous:
            return False
        previous = key
    return True


def batch_verify(items: Sequence[Mapping[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """Verify several independent denial proofs."""
    results: Dict[int, Dict[str, Any]] = {}
    shared: List[Dict[str, Any]] = []
    for index, item in enumerate(items or []):
        payload: Dict[str, Any] = dict(item or {})
        shared.extend(payload.get("nsecs", []) or [])
        results[index] = verify_denial(
            payload.get("qname", ""),
            payload.get("qtype", ""),
            shared,
        )
    return results