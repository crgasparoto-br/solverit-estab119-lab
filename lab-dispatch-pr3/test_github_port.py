import unittest

from github_port import GitHubPort, ROOT
from once import CLAIM, HEAD

SHA = "a" * 40


class Tests(unittest.TestCase):
    def port(self, answer):
        self.calls = []
        def transport(*args):
            self.calls.append(args)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return GitHubPort(read_token="synthetic-read", write_token="synthetic-write",
                          controller_sha=SHA, app_id=1, app_slug="fixture-only",
                          claim_ruleset=2, approval_is_current=lambda: False,
                          transport=transport)

    def test_claim_only_accepts_exact_new_ref_ack(self):
        for status, ref, sha, expected in [
            (201, CLAIM, SHA, True), (201, CLAIM, HEAD, False),
            (201, "refs/tags/foreign", SHA, False), (200, CLAIM, SHA, False),
            (422, CLAIM, SHA, False), (409, CLAIM, SHA, False),
        ]:
            with self.subTest(status=status, ref=ref, sha=sha):
                port = self.port((status, {"ref": ref, "object": {"sha": sha}}))
                self.assertIs(port.create_immutable_claim(CLAIM), expected)
                self.assertEqual(self.calls, [
                    ("POST", ROOT + "/git/refs", "synthetic-write", {"ref": CLAIM, "sha": SHA})
                ])

    def test_foreign_target_fails_before_transport(self):
        port = self.port((200, {"merged": True}))
        with self.assertRaises(ValueError):
            port.create_immutable_claim("refs/tags/foreign")
        for pr, head in [(322, HEAD), (3, SHA)]:
            with self.assertRaises(ValueError):
                port.merge_once(pr=pr, head=head)
        self.assertFalse(self.calls)

    def test_merge_only_requires_normal_merge_and_expected_head(self):
        port = self.port((200, {"merged": True}))
        port.merge_once(pr=3, head=HEAD)
        self.assertEqual(self.calls, [
            ("PUT", ROOT + "/pulls/3/merge", "synthetic-write",
             {"sha": HEAD, "merge_method": "merge"})
        ])

    def test_ambiguous_transport_reports_without_retry(self):
        port = self.port(OSError("lost"))
        with self.assertRaises(OSError):
            port.merge_once(pr=3, head=HEAD)
        self.assertEqual(len(self.calls), 1)

    def test_administrative_proof_absent_never_fetches_app_or_transmits(self):
        port = self.port((200, {}))
        self.assertFalse(port.gates_ok())
        self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
