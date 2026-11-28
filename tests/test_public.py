"""Public smoke tests for DNSSEC NSEC denial proofs."""

from __future__ import annotations

from nsecproof import batch_verify, check_zone_order, covers, parse_nsec, verify_denial


def test_nsec_type_bitmap_is_parsed() -> None:
    parsed = parse_nsec("c.example. A RRSIG NSEC")
    assert parsed["types"] == ["A", "RRSIG", "NSEC"]
    nsec = {"owner": "a.example", **parsed}
    assert covers(nsec, "b.example") is True


def test_interval_endpoints_are_exclusive() -> None:
    nsec = {"owner": "a.example", "next": "c.example", "types": []}
    assert covers(nsec, "b.example") is True
    assert covers(nsec, "a.example") is False
    assert covers(nsec, "c.example") is False


def test_nxdomain_requires_a_wildcard_proof() -> None:
    nsecs = [{"owner": "a.example", "next": "m.example", "types": ["A"]}]
    result = verify_denial("b.example", "A", nsecs)
    assert result["ok"] is False
    assert result["error"] == "nsec-wildcard-proof"


def test_nsec3_must_not_be_mixed_with_nsec() -> None:
    nsecs = [
        {"kind": "NSEC3", "owner": "h.example", "next": "a.example", "types": []},
        {"owner": "a.example", "next": "m.example", "types": ["A"]},
    ]
    result = verify_denial("b.example", "A", nsecs)
    assert result["ok"] is False
    assert result["error"] == "nsec-nsec3-mixed"


def test_batch_proofs_are_isolated() -> None:
    cover = {"owner": "!.example", "next": "z.example", "types": ["A"]}
    items = [
        {"qname": "b.example", "qtype": "A", "nsecs": [cover]},
        {"qname": "c.example", "qtype": "A", "nsecs": []},
    ]
    result = batch_verify(items)
    assert result[0]["ok"] is True
    assert result[1]["ok"] is False