import concurrent.futures
import dataclasses
import sqlite3
import tempfile
import unittest
from pathlib import Path

from once import CLAIM, EXPECTED, HEAD, PR, run


class Port:
    def __init__(self, path, *, gates=(True, True), identities=(EXPECTED, EXPECTED),
                 drop_claim_ack=False, drop_merge_ack=False):
        self.path = path
        self.gates = iter(gates)
        self.identities = iter(identities)
        self.drop_claim_ack = drop_claim_ack
        self.drop_merge_ack = drop_merge_ack

    def authenticate_candidate(self):
        return next(self.identities)

    def gates_ok(self):
        return next(self.gates)

    def create_immutable_claim(self, ref):
        with sqlite3.connect(self.path, timeout=3) as conn:
            added = conn.execute("INSERT OR IGNORE INTO claims VALUES (?)", (ref,)).rowcount
        if added and self.drop_claim_ack:
            raise OSError("synthetic lost create response")
        return added == 1

    def merge_once(self, *, pr, head):
        assert (pr, head) == (PR, HEAD)
        with sqlite3.connect(self.path, timeout=3) as conn:
            conn.execute("INSERT INTO sends VALUES (?,?)", (pr, head))
        if self.drop_merge_ack:
            raise OSError("synthetic lost merge response")


class Tests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path = Path(t.name) / "claims.sqlite3"
        with sqlite3.connect(self.path) as conn:
            conn.executescript("CREATE TABLE claims(name TEXT PRIMARY KEY);"
                               "CREATE TABLE sends(pr INTEGER, head TEXT);")

    def counts(self):
        with sqlite3.connect(self.path) as conn:
            return (conn.execute("SELECT count(*) FROM claims WHERE name=?", (CLAIM,)).fetchone()[0],
                    conn.execute("SELECT count(*) FROM sends").fetchone()[0])

    def test_single_success_across_two_concurrent_executors(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, [Port(self.path), Port(self.path)]))
        self.assertCountEqual(results, ["reconcile-only", "held-no-send"])
        self.assertEqual(self.counts(), (1, 1))

    def test_claim_response_lost_then_new_executor_cannot_send(self):
        self.assertEqual(run(Port(self.path, drop_claim_ack=True)), "claim-unknown-no-send")
        self.assertEqual(run(Port(self.path)), "held-no-send")
        self.assertEqual(self.counts(), (1, 0))

    def test_merge_response_lost_then_new_executor_cannot_resend(self):
        self.assertEqual(run(Port(self.path, drop_merge_ack=True)), "reconcile-only")
        self.assertEqual(run(Port(self.path)), "held-no-send")
        self.assertEqual(self.counts(), (1, 1))

    def test_gate_lost_after_durable_claim_does_not_send(self):
        self.assertEqual(run(Port(self.path, gates=(True, False))), "held-no-send")
        self.assertEqual(run(Port(self.path)), "held-no-send")
        self.assertEqual(self.counts(), (1, 0))

    def test_drift_after_claim_does_not_send(self):
        changed = dataclasses.replace(EXPECTED, base="changed")
        self.assertEqual(run(Port(self.path, identities=(EXPECTED, changed))), "held-no-send")
        self.assertEqual(self.counts(), (1, 0))

    def test_gate_absent_never_claims_or_sends(self):
        self.assertEqual(run(Port(self.path, gates=(None,))), "blocked")
        self.assertEqual(self.counts(), (0, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
