"""Envelope-binding regression tests for 0.1.13 — adversarial audit 2026-11-27 item 5.

0.1.12's verify_export() covered the event chain (order, duplicates, count, payload hashes)
but accepted tampering with the OUTER envelope: changing client_id or chain_unparseable_at
still verified OK (audit final-checks.json /export_mutations: wrong_owner=True,
corrupt_flag=True). This file pins every envelope claim to the anchors the server's own
export builder already provides (lens-swarm edge >= 1.8.3, read off the shipped 1.8.8h
_build_bundle — no new signing scheme invented):

  * each ledger record's client_id lives inside the SIGNED payload and the export filters
    records on it, so the envelope client_id must equal every event's signed client_id;
  * the genesis-to-head walk BREAKS at the first unparseable ledger line, so a genuine
    chain_unparseable_at equals head_index and exceeds every included event index;
  * since/until filter the signed per-event ts, so no genuine bundle carries an event
    outside its declared window, and never since > until;
  * head_index bounds every index, and head_sha equals the last event's own sha whenever
    that event sits at the head of the ledger.

Envelope claims that are present-but-inconsistent => verification returns False.
An unknown envelope contract (foreign "schema") => SwarmError: shape problem, not a verdict.

Run:  python3 -m unittest discover -s tests   (from the repo root)
"""
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.pop("PALSWARM_KEY", None)

from proprioceptive_swarm import Swarm, SwarmError  # noqa: E402
from test_client import chain_record  # noqa: E402

CID = "c-1"
OTHER = "c-2"
# (owner, ts) per global ledger line, positions 1000..1006; the last line belongs to CID
# so head_sha is cross-checkable against a signed event in the honest fixture.
SPEC = [(OTHER, 1764000000), (CID, 1764000001), (CID, 1764000002),
        (OTHER, 1764000003), (CID, 1764000004), (OTHER, 1764000005),
        (CID, 1764000006)]


def _build_ledger(spec, start=1000):
    rows, prev = [], ""
    for i, (cid, ts) in enumerate(spec):
        rec = chain_record(prev, start + i, event="hook", client_id=cid, ts=ts)
        rows.append(rec)
        prev = rec["sha"]
    return rows


def _server_bundle(bad_at=None, since=None, until=None, cid=CID):
    """Exact GET /v1/swarm/export shape of edge 1.8.8h _build_bundle (incl. the break
    semantics that set chain_unparseable_at == head_index at the corrupt line)."""
    rows = _build_ledger(SPEC)
    events, prev = [], ""
    for e in rows:
        if bad_at is not None and e["index"] >= bad_at:
            break                       # server stops the walk at the corrupt line
        ts = int(e.get("ts") or 0)
        if e.get("client_id") == cid and (since is None or ts >= since) and (until is None or ts <= until):
            b = dict(e)
            b["prev_sha"] = prev        # walk anchor: sha of the preceding LEDGER line
            b["index"] = e["index"]
            b["event_type"] = e["event"]
            events.append(b)
        prev = e["sha"]
    parsed = [x for x in rows if bad_at is None or x["index"] < bad_at]
    bundle = {"product": "lens-swarm", "schema": "lens-receipt-bundle-v1", "client_id": cid,
              "generated_ts": 1764000999, "since": since, "until": until,
              "events": events, "count": len(events),
              "head_sha": parsed[-1]["sha"] if parsed else "",
              "head_index": bad_at if bad_at is not None else rows[-1]["index"],
              "truncated": False,
              "chain_rule": "sha == sha256(prev_sha + json.dumps(event minus "
                            "{sha,prev,prev_sha,index,event_type}, sort_keys=True))"}
    if bad_at is not None:
        bundle["chain_unparseable_at"] = bad_at
    return bundle


def _mut(**fields):
    b = _server_bundle()
    b.update(fields)
    return b


class TestEnvelopeHonestShapes(unittest.TestCase):
    """Regression guards: everything the server genuinely emits must still verify."""

    def test_honest_full_bundle_true(self):
        self.assertTrue(Swarm.verify_export(None, _server_bundle()))

    def test_honest_windowed_bundle_true(self):
        self.assertTrue(Swarm.verify_export(None, _server_bundle(since=1764000001,
                                                                 until=1764000005)))

    def test_honest_unparseable_bundle_true(self):
        b = _server_bundle(bad_at=1005)
        self.assertEqual(b["chain_unparseable_at"], b["head_index"])
        self.assertTrue(Swarm.verify_export(None, b))

    def test_legacy_schemaless_bundle_unaffected(self):
        b = _server_bundle()
        legacy = {"events": b["events"]}
        self.assertTrue(Swarm.verify_export(None, legacy))


class TestEnvelopeIdentityBinding(unittest.TestCase):
    """Audit reproduction wrong_owner: changing the outer client_id must now FAIL."""

    def test_outer_client_id_change_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(client_id="c-evil")))

    def test_outer_client_id_removal_rejected(self):
        b = _server_bundle()
        del b["client_id"]
        self.assertFalse(Swarm.verify_export(None, b))

    def test_outer_client_id_empty_or_wrong_type_rejected(self):
        for bad in ("", 7, True, ["c-1"]):
            self.assertFalse(Swarm.verify_export(None, _mut(client_id=bad)),
                             msg="client_id=%r accepted" % (bad,))

    def test_legacy_envelope_client_id_needs_signed_match(self):
        # A payload that never carried client_id cannot back an outer client_id claim —
        # whether or not the bundle declares the v1 schema, the claim must stay unanchored:
        e = chain_record("", 5, event="hook", ts=1764000001)   # no client_id in the payload
        self.assertFalse(Swarm.verify_export(None, {"client_id": CID, "events": [e]}))
        self.assertTrue(Swarm.verify_export(None, {"events": [e]}))   # no claim => unchanged


class TestEnvelopeCorruptFlag(unittest.TestCase):
    """Audit reproduction corrupt_flag: inject/alter chain_unparseable_at must FAIL."""

    def test_injected_flag_on_healthy_bundle_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(chain_unparseable_at=1002)))

    def test_altered_flag_rejected(self):
        b = _server_bundle(bad_at=1005)
        for flag in (1004, 1006, 1):    # below/equal-an-event-index, past head_index
            self.assertFalse(Swarm.verify_export(None, dict(b, chain_unparseable_at=flag)),
                             msg="flag=%r accepted" % flag)

    def test_flag_type_garbage_rejected(self):
        for bad in ("banana", True, 0, -3, 1005.0):
            self.assertFalse(Swarm.verify_export(None, _mut(chain_unparseable_at=bad)),
                             msg="flag=%r accepted" % (bad,))


class TestEnvelopeSelectorFields(unittest.TestCase):
    """since/until are export selectors over the SIGNED per-event ts: declared window
    must contain every event (widening a window cannot be disproven offline — the server
    proof/verify surfaces own delivery; narrowing below included events can and must fail)."""

    def test_since_raised_above_events_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(since=1764000005)))

    def test_until_lowered_below_events_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(until=1764000003)))

    def test_inverted_window_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(since=1764000100, until=1764000000)))

    def test_selector_type_garbage_rejected(self):
        for bad in ("x", True, 1.5):
            self.assertFalse(Swarm.verify_export(None, _mut(since=bad)), msg="since=%r" % (bad,))
            self.assertFalse(Swarm.verify_export(None, _mut(until=bad)), msg="until=%r" % (bad,))


class TestEnvelopeHeadAnchors(unittest.TestCase):
    def test_head_index_below_events_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(head_index=999)))

    def test_head_index_type_garbage_rejected(self):
        for bad in ("1006", True, 0):
            self.assertFalse(Swarm.verify_export(None, _mut(head_index=bad)), msg=repr(bad))

    def test_head_sha_wrong_format_rejected(self):
        self.assertFalse(Swarm.verify_export(None, _mut(head_sha="abc")))

    def test_head_sha_change_at_owned_head_rejected(self):
        b = _server_bundle()             # last ledger line belongs to CID
        tampered = dict(b, head_sha="f" * 64)
        self.assertFalse(Swarm.verify_export(None, tampered))


class TestEnvelopeSchemaContract(unittest.TestCase):
    def test_unknown_schema_raises(self):
        with self.assertRaises(SwarmError):
            Swarm.verify_export(None, _mut(schema="lens-receipt-bundle-v2"))

    def test_null_schema_treated_as_legacy(self):
        self.assertTrue(Swarm.verify_export(None, _mut(schema=None)))

    def test_envelope_field_type_claims_enforced(self):
        self.assertFalse(Swarm.verify_export(None, _mut(truncated="yes")))
        self.assertFalse(Swarm.verify_export(None, _mut(product=5)))
        self.assertFalse(Swarm.verify_export(None, _mut(generated_ts=1.5)))
        self.assertFalse(Swarm.verify_export(None, _mut(generated_ts=True)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
