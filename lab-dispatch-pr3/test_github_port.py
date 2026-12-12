import contextlib
import threading
import unittest

from github_port import GitHubPort, ROOT
from once import CLAIM, HEAD, EXPECTED

SHA = "a" * 40


class LocalAuthority:
    """Mock single ordering boundary; deliberately not deployable authority."""
    def __init__(self):
        self.lock = threading.RLock()
        self.active = True

    def revoke(self):
        with self.lock:
            self.active = False

    def current(self):
        with self.lock:
            return self.active

    @contextlib.contextmanager
    def authorize_transmission(self, candidate):
        with self.lock:
            yield self.active and candidate == EXPECTED


class Tests(unittest.TestCase):
    def port(self, answer, *, authority=None):
        self.calls = []
        def transport(*args):
            self.calls.append(args)
            if callable(answer):
                return answer(*args)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return GitHubPort(read_token="synthetic-read", write_token="synthetic-write",
                          controller_sha=SHA, app_id=1, app_slug="fixture-only",
                          claim_ruleset=2, approval_is_current=authority.current if authority else lambda: False,
                          authority=authority,
                          transport=transport)

    def prepare(self, answer):
        authority = LocalAuthority()
        def staged(method, path, *args):
            if method == "POST":
                return 201, {"ref": CLAIM, "object": {"sha": SHA}}
            if method == "GET":
                return 200, {"ref": CLAIM, "object": {"sha": SHA, "type": "commit"}}
            if isinstance(answer, Exception):
                raise answer
            return answer
        port = self.port(staged, authority=authority)
        port.gates_ok = authority.current
        port.authenticate_candidate = lambda: EXPECTED
        self.assertTrue(port.create_immutable_claim(CLAIM))
        self.calls.clear()
        return port, authority

    def test_claim_only_accepts_exact_new_ref_ack(self):
        for status, ref, sha, expected in [
            (201, CLAIM, SHA, True), (201, CLAIM, HEAD, False),
            (201, "refs/tags/foreign", SHA, False), (200, CLAIM, SHA, False),
            (422, CLAIM, SHA, False), (409, CLAIM, SHA, False),
        ]:
            with self.subTest(status=status, ref=ref, sha=sha):
                def staged(method, path, token, body=None):
                    if method == "POST":
                        return status, {"ref": ref, "object": {"sha": sha}}
                    return 200, {"ref": CLAIM, "object": {"sha": SHA, "type": "commit"}}
                port = self.port(staged, authority=LocalAuthority())
                port.gates_ok = lambda: True
                self.assertIs(port.create_immutable_claim(CLAIM), expected)
                self.assertEqual(self.calls[:1], [
                    ("POST", ROOT + "/git/refs", "synthetic-write", {"ref": CLAIM, "sha": SHA})
                ])
                self.assertEqual(len(self.calls), 2 if expected else 1)

    def test_foreign_target_fails_before_transport(self):
        port = self.port((200, {"merged": True}))
        with self.assertRaises(ValueError):
            port.create_immutable_claim("refs/tags/foreign")
        for pr, head in [(322, HEAD), (3, SHA)]:
            with self.assertRaises(ValueError):
                port.merge_once(pr=pr, head=head)
        self.assertFalse(self.calls)

    def test_merge_only_requires_normal_merge_and_expected_head(self):
        port, _ = self.prepare((200, {"merged": True}))
        port.merge_once(pr=3, head=HEAD)
        with self.assertRaises(OSError):
            port.merge_once(pr=3, head=HEAD)
        self.assertEqual(self.calls, [
            ("PUT", ROOT + "/pulls/3/merge", "synthetic-write",
             {"sha": HEAD, "merge_method": "merge"})
        ])

    def test_ambiguous_transport_reports_without_retry(self):
        port, _ = self.prepare(OSError("lost"))
        with self.assertRaises(OSError):
            port.merge_once(pr=3, head=HEAD)
        self.assertEqual(len(self.calls), 1)

    def test_correct_identity_cannot_call_adapter_directly_without_claim(self):
        port = self.port((200, {"merged": True}), authority=LocalAuthority())
        with self.assertRaises(OSError):
            port.merge_once(pr=3, head=HEAD)
        self.assertFalse(self.calls)

    def test_readback_mismatch_leaves_claim_unverified(self):
        def staged(method, path, *args):
            if method == "POST":
                return 201, {"ref": CLAIM, "object": {"sha": SHA}}
            return 200, {"ref": CLAIM, "object": {"sha": HEAD, "type": "commit"}}
        port = self.port(staged, authority=LocalAuthority())
        port.gates_ok = lambda: True
        self.assertFalse(port.create_immutable_claim(CLAIM))
        with self.assertRaises(OSError):
            port.merge_once(pr=3, head=HEAD)
        self.assertEqual([c[0] for c in self.calls], ["POST", "GET"])

    def test_revocation_confirmed_after_last_remote_gate_blocks_transport(self):
        port, authority = self.prepare((200, {"merged": True}))
        def final_remote_gate():
            authority.revoke()
            return True  # Simulates stale eligibility from the remote read.
        port.gates_ok = final_remote_gate
        with self.assertRaises(OSError):
            port.merge_once(pr=3, head=HEAD)
        self.assertFalse(self.calls)

    def test_administrative_proof_absent_never_fetches_app_or_transmits(self):
        port = self.port((200, {}))
        self.assertFalse(port.gates_ok())
        self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
