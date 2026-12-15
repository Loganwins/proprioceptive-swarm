"""Fix-train regression tests for 0.1.12 — one per confirmed adversarial-audit defect.

Audit source: adversarial audit 2026-11-26 (external), ISOLATED COMPONENT RESULTS.
  S1  health() emitted unwrapped exceptions (HTTPError / JSONDecodeError) on malformed
      responses and returned non-dict payloads instead of failing typed.
  S2  Huge-int state values and infinite export timestamps raised unwrapped
      OverflowError; fractional export timestamps truncated silently.
  S3  verify_export() accepted REVERSED, DUPLICATED and TRUNCATED event lists because
      it only recomputed per-event hashes.
  S4  A same-host HTTPS->HTTP redirect retained the API key header (cross-host strips).

Run:  python3 -m unittest discover -s tests   (from the repo root)
"""
import hashlib, json, os, sys, unittest, urllib.request, urllib.error
from email.message import Message

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # importable under both
# unittest discover -s tests AND `python -m unittest tests.test_...`
os.environ.pop("PALSWARM_KEY", None)

from proprioceptive_swarm import Swarm, SwarmError, SwarmNotAuthorized  # noqa: E402
from proprioceptive_swarm import client  # noqa: E402

from test_client import StubCase, chain_record, _hdr  # noqa: E402

HUGE = 10 ** 400


def raw_response(body: bytes, code=200):
    """Stub route that writes a raw (possibly non-JSON) body."""
    def handler(h):
        h.send_response(code)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
        return None
    return handler


# ------------------------------------------------------------------------------ S1
class TestS1HealthTypedErrors(StubCase):
    """S1: health() must wrap EVERY HTTP/parse failure in SwarmError with
    the original exception as __cause__, and must reject non-dict success bodies."""

    def test_health_ok_dict_passthrough(self):
        self.srv.routes[("GET", "/v1/swarm/health")] = (200, {"backend_up": True, "v": "1.8.8e"})
        out = Swarm(api_key="k").health()
        self.assertEqual(out["backend_up"], True)

    def test_health_http_errors_wrapped_with_cause(self):
        for code in (400, 404, 429, 500, 502):
            self.srv.routes[("GET", "/v1/swarm/health")] = raw_response(b"{}", code)
            with self.assertRaises(SwarmError, msg="HTTP %s escaped untyped" % code) as cm:
                Swarm(api_key="k").health()
            self.assertIsInstance(cm.exception.__cause__, urllib.error.HTTPError)

    def test_health_auth_errors_typed(self):
        for code in (401, 403):
            self.srv.routes[("GET", "/v1/swarm/health")] = raw_response(b"{}", code)
            with self.assertRaises(SwarmNotAuthorized):
                Swarm(api_key="k").health()

    def test_health_non_json_body_wrapped_with_cause(self):
        self.srv.routes[("GET", "/v1/swarm/health")] = raw_response(b"not json")
        with self.assertRaises(SwarmError) as cm:
            Swarm(api_key="k").health()
        self.assertIsInstance(cm.exception.__cause__, ValueError)  # JSONDecodeError

    def test_health_empty_body_wrapped(self):
        self.srv.routes[("GET", "/v1/swarm/health")] = raw_response(b"")
        with self.assertRaises(SwarmError):
            Swarm(api_key="k").health()

    def test_health_non_dict_success_bodies_rejected(self):
        for body in (b"[]", b"null", b'"text"', b"42"):
            self.srv.routes[("GET", "/v1/swarm/health")] = raw_response(body)
            with self.assertRaises(SwarmError, msg="body %r returned untyped" % body):
                Swarm(api_key="k").health()

    def test_health_connection_error_wrapped_with_cause(self):
        saved = client.API
        client.API = "http://127.0.0.1:1"  # nothing listens there
        try:
            with self.assertRaises(SwarmError) as cm:
                Swarm(api_key="k").health()
            self.assertIsNotNone(cm.exception.__cause__)
        finally:
            client.API = saved


# ------------------------------------------------------------------------------ S2
class TestS2NumericValidation(StubCase):
    """S2: huge-int states / infinite or fractional export timestamps must raise
    typed SwarmError pre-wire — never OverflowError, never silent truncation."""

    def test_hook_huge_int_state_typed(self):
        st = [1.0] * 16
        st[3] = HUGE
        with self.assertRaises(SwarmError) as cm:
            self.sw().hook("phi-2", st)
        self.assertIsInstance(cm.exception.__cause__, OverflowError)
        self.assertEqual(self.wire(), [])  # nothing sent, no quota burned

    def test_agents_gate_huge_int_state_typed(self):
        st = [1.0] * 16
        st[15] = HUGE
        with self.assertRaises(SwarmError):
            self.sw().agents_gate("agt_x", st)
        self.assertEqual(self.wire(), [])

    def test_export_infinite_since_typed(self):
        for bad in (float("inf"), float("-inf")):
            with self.assertRaises(SwarmError) as cm:
                self.sw().export(since=bad)
            self.assertNotIsInstance(cm.exception, OverflowError)
            self.assertIsInstance(cm.exception.__cause__, OverflowError)
        with self.assertRaises(SwarmError):
            self.sw().export(until=float("nan"))

    def test_export_fractional_timestamp_raises_not_truncates(self):
        with self.assertRaises(SwarmError) as cm:
            self.sw().export(since=1796441965.5)
        self.assertIn("truncat", str(cm.exception).lower())
        self.assertEqual(self.wire(), [])

    def test_export_whole_float_and_int_still_accepted(self):
        self.srv.routes[("GET", "/v1/swarm/export")] = (200, {"events": [], "count": 0})
        self.sw().export(since=1796441965.0, until=200)
        path = self.srv.hits[-1][1]
        self.assertIn("since=1796441965", path)
        self.assertIn("until=200", path)


# ------------------------------------------------------------------------------ S3
def _live_bundle(n=5):
    """A bundle in the published server shape: schema lens-receipt-bundle-v1,
    global strictly-increasing indices, declared count, adjacent prev_sha anchors."""
    events, prev = [], ""
    for i in range(n):
        rec = chain_record(prev, 1039 + i, event="answer", client_id="c-1", ts=1764000000 + i)
        events.append(rec)
        prev = rec["sha"]
    return {"product": "lens-swarm", "schema": "lens-receipt-bundle-v1", "client_id": "c-1",
            "events": events, "count": n, "truncated": False}


class TestS3ExportSequenceChecks(unittest.TestCase):
    """S3: verification must reject reversed, duplicated and truncated exports while
    still accepting honest index gaps and (by documented design) empty exports."""

    def setUp(self):
        self.v = Swarm.verify_export

    def test_valid_live_bundle_true(self):
        self.assertTrue(self.v(None, _live_bundle()))

    def test_reversed_rejected(self):
        b = _live_bundle()
        rev = dict(b, events=list(reversed(b["events"])))
        self.assertFalse(self.v(None, rev))

    def test_duplicated_event_rejected(self):
        b = _live_bundle()
        dupe = b["events"][:2] + [b["events"][1]] + b["events"][2:]
        self.assertFalse(self.v(None, dict(b, events=dupe)))

    def test_truncated_rejected_via_count(self):
        b = _live_bundle()
        self.assertFalse(self.v(None, dict(b, events=b["events"][:-1])))

    def test_empty_bundle_still_valid_by_design(self):
        self.assertTrue(self.v(None, {"events": [], "count": 0}))
        self.assertTrue(self.v(None, {"events": []}))

    def test_honest_gap_still_valid(self):
        e1 = chain_record("", 10, event="signup", client_id="c-1")
        e2 = chain_record(e1["sha"], 11, event="hook", client_id="c-1")
        e3 = chain_record(e2["sha"], 13, event="hook", client_id="c-1")
        self.assertTrue(self.v(None, {"events": [e1, e2, e3], "count": 3}))

    def test_count_zero_with_events_rejected(self):
        b = _live_bundle()
        self.assertFalse(self.v(None, dict(b, count=0)))


# ------------------------------------------------------------------------------ S4
class TestS4SchemeDowngradeStrip(unittest.TestCase):
    """S4: the API key must be stripped on ANY HTTPS->HTTP downgrade, even same-host."""

    def test_same_host_https_to_http_strips_key(self):
        h = client._SafeRedirect()
        req = urllib.request.Request("https://api.example.com/v1/swarm/health",
                                     headers={"X-API-Key": "s"})
        new = h.redirect_request(req, None, 302, "Found", Message(),
                                 "http://api.example.com/v1/swarm/health")
        self.assertIsNotNone(new)
        self.assertFalse(_hdr(new, "x-api-key"))

    def test_same_host_https_to_https_keeps_key(self):
        h = client._SafeRedirect()
        req = urllib.request.Request("https://api.example.com/v1/x", headers={"X-API-Key": "s"})
        new = h.redirect_request(req, None, 302, "Found", Message(),
                                 "https://api.example.com/v1/y")
        self.assertTrue(_hdr(new, "x-api-key"))

    def test_same_host_http_to_http_keeps_key(self):
        h = client._SafeRedirect()
        req = urllib.request.Request("http://api.example.com/v1/x", headers={"X-API-Key": "s"})
        new = h.redirect_request(req, None, 302, "Found", Message(),
                                 "http://api.example.com/v1/y")
        self.assertTrue(_hdr(new, "x-api-key"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
