"""Draft GitHub adapter; only the private lab's existing synthetic PR is writable."""
import http.client
import json
import re

from once import BASE, Binding, CLAIM, EXPECTED, HEAD, PREVIEW, PR, REPOSITORY, TARGET, TREE

API = "api.github.com"
ROOT = "/repos/crgasparoto-br/solverit-estab119-lab"
CHECK = 150426836212
RUN = 48911232563
CHECK_NAME = "ESTAB-119 fixture integrity"
CHECK_APP = 15368
CHECK_SUITE = 132226629399
CHECK_WORKFLOW = 450570857
OLDER_CHECK = 150425958837


class GitHubPort:
    def __init__(self, *, read_token, write_token, controller_sha, app_id, app_slug,
                 claim_ruleset, approval_is_current, authority=None, transport=None):
        if not re.fullmatch(r"[a-f0-9]{40}", controller_sha):
            raise ValueError("invalid controller identity")
        if (type(app_id) is not int or app_id <= 0 or type(claim_ruleset) is not int
                or claim_ruleset <= 0 or not re.fullmatch(r"[a-z0-9-]{1,100}", app_slug)):
            raise ValueError("invalid app or claim ruleset")
        self.read_token = read_token
        self.write_token = write_token
        self.sha = controller_sha
        self.app_id = app_id
        self.app_slug = app_slug
        self.claim_ruleset = claim_ruleset
        self.approval_is_current = approval_is_current
        self.authority = authority
        self._claim_verified = False
        self._attempt_consumed = False
        self.transport = self._http if transport is None else transport

    @staticmethod
    def _http(method, path, token, body=None):
        # Fresh connection, no redirects, no retries, no response bodies in logs.
        conn = http.client.HTTPSConnection(API, timeout=10)
        try:
            headers = {"User-Agent": "ESTAB119-synthetic-lab",
                       "Authorization": "Bearer " + token,
                       "Accept": "application/vnd.github+json",
                       "X-GitHub-Api-Version": "2022-11-28"}
            payload = None if body is None else json.dumps(body).encode("utf-8")
            if payload is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            raw = response.read(1_048_577)
            if len(raw) > 1_048_576:
                raise OSError("response exceeded limit")
            return response.status, json.loads(raw)
        except (http.client.HTTPException, ValueError) as exc:
            raise OSError("unconfirmed GitHub response") from exc
        finally:
            conn.close()

    def get(self, path, *, application=False):
        token = self.write_token if application else self.read_token
        status, data = self.transport("GET", path, token)
        if status != 200 or not isinstance(data, dict):
            raise OSError("GitHub read unconfirmed")
        return data

    def authenticate_candidate(self):
        p = self.get(ROOT + "/pulls/3")
        h, b = p["head"], p["base"]
        if not (p["state"] == "open" and p["draft"] is False and p["merged"] is False
                and p["auto_merge"] is None and h["repo"]["id"] == REPOSITORY
                and h["ref"] == "fixture/estab119-lane-positive"
                and p["mergeable"] is True and p["changed_files"] == 1 and p["commits"] == 1
                and p["merge_commit_sha"] == PREVIEW):
            return None
        commit = self.get(ROOT + "/git/commits/" + PREVIEW)
        return Binding(b["repo"]["id"], p["number"], b["ref"], h["sha"], b["sha"],
                       commit["sha"], commit["tree"]["sha"],
                       tuple(parent["sha"] for parent in commit["parents"]))

    def rule(self, rule_id, ref, target="branch"):
        d = self.get(ROOT + "/rulesets/" + str(rule_id))
        conditions = d.get("conditions", {}).get("ref_name", {})
        if not (d.get("id") == rule_id and d.get("enforcement") == "active"
                and d.get("target") == target and conditions.get("exclude") == []
                and ref in conditions.get("include", []) and not d.get("parent_ruleset_id")):
            return {}
        return d

    def gates_ok(self):
        # A real approval/receipt verifier and an effective-rule read must be supplied
        # by the protected workflow. The laboratory callback is not a production authority.
        if self.authority is None or self.approval_is_current() is not True:
            return False
        scope = self.get("/installation/repositories?per_page=2", application=True)
        if (scope.get("total_count") != 1
                or [r.get("id") for r in scope.get("repositories", [])] != [REPOSITORY]):
            return False
        ref = "refs/heads/" + TARGET
        lock = self.rule(29336927, ref)
        checks = self.rule(29336937, ref)
        candidate = self.rule(29332126, "refs/heads/fixture/estab119-lane-positive")
        claim = self.rule(self.claim_ruleset, CLAIM, "tag")
        if not (all((lock, checks, candidate, claim))
                and lock["conditions"]["ref_name"]["include"] == [ref]
                and checks["conditions"]["ref_name"]["include"] == [ref]
                and claim["conditions"]["ref_name"]["include"] == [CLAIM]
                and lock.get("rules") == [{"type": "update"}]
                and all(x.get("bypass_actors") == [] for x in (checks, candidate, claim))
                and lock.get("bypass_actors") == [{"actor_id": self.app_id,
                                                  "actor_type": "Integration",
                                                  "bypass_mode": "pull_request"}]
                and {r["type"] for r in claim["rules"]} == {"update", "deletion"}
                and {r["type"] for r in candidate["rules"]}
                == {"deletion", "non_fast_forward", "creation", "update"}):
            return False
        rules = {r["type"]: r.get("parameters", {}) for r in checks["rules"]}
        strict = rules.get("required_status_checks", {})
        if not (set(rules) == {"deletion", "non_fast_forward", "pull_request",
                              "required_status_checks"}
                and "merge" in rules["pull_request"].get("allowed_merge_methods", [])
                and strict.get("strict_required_status_checks_policy") is True
                and strict.get("required_status_checks") ==
                [{"context": CHECK_NAME, "integration_id": CHECK_APP}]):
            return False
        status, effective = self.transport("GET", ROOT + "/rules/branches/" + TARGET,
                                           self.read_token)
        expected_sources = {(29336927, "update")} | {
            (29336937, kind) for kind in rules
        }
        if (status != 200 or not isinstance(effective, list)
                or {(e.get("ruleset_id"), e.get("type")) for e in effective} != expected_sources
                or len(effective) != len(expected_sources)):
            return False
        effective_check = next((e.get("parameters") for e in effective
                                if e.get("type") == "required_status_checks"), None)
        if effective_check != strict:
            return False
        check = self.get(ROOT + "/check-runs/" + str(CHECK))
        run = self.get(ROOT + "/actions/runs/" + str(RUN))
        jobs = self.get(ROOT + "/actions/runs/" + str(RUN) + "/attempts/1/jobs")
        matches = [j for j in jobs.get("jobs", []) if j.get("id") == CHECK]
        latest = self.get(ROOT + "/commits/" + HEAD + "/check-runs?filter=latest&check_name=ESTAB-119%20fixture%20integrity&per_page=10")
        check_history = {c.get("id"): c for c in latest.get("check_runs", [])}
        return (check.get("name") == CHECK_NAME and check.get("head_sha") == HEAD
                and check.get("app", {}).get("id") == CHECK_APP
                and check.get("check_suite", {}).get("id") == CHECK_SUITE
                and check.get("status") == "completed" and check.get("conclusion") == "success"
                and run.get("head_sha") == HEAD and run.get("event") == "pull_request"
                and run.get("repository", {}).get("id") == REPOSITORY
                and run.get("head_repository", {}).get("id") == REPOSITORY
                and run.get("check_suite_id") == CHECK_SUITE
                and run.get("workflow_id") == CHECK_WORKFLOW
                and run.get("path") == ".github/workflows/estab119-lane-fixture.yml"
                and run.get("run_attempt") == 1 and run.get("conclusion") == "success"
                and len(matches) == 1 and matches[0].get("run_id") == RUN
                and matches[0].get("name") == CHECK_NAME and matches[0].get("conclusion") == "success"
                and latest.get("total_count") == len(check_history)
                and set(check_history) == {CHECK, OLDER_CHECK}
                and check_history[CHECK].get("conclusion") == "success"
                and check_history[OLDER_CHECK].get("conclusion") == "failure"
                and check_history[OLDER_CHECK].get("completed_at") == "2026-12-12T01:10:22Z"
                and check_history[CHECK].get("completed_at") == "2026-12-12T01:12:32Z")

    def create_immutable_claim(self, ref):
        if ref != CLAIM:
            raise ValueError("unexpected claim ref")
        if self._claim_verified or self._attempt_consumed or not self.gates_ok():
            return False
        status, obj = self.transport("POST", ROOT + "/git/refs", self.write_token,
                                     {"ref": CLAIM, "sha": self.sha})
        if (status != 201 or not isinstance(obj, dict) or obj.get("ref") != CLAIM
                or obj.get("object", {}).get("sha") != self.sha):
            return False
        current = self.get(ROOT + "/git/ref/" + CLAIM.removeprefix("refs/"))
        self._claim_verified = (current.get("ref") == CLAIM
                                and current.get("object", {}).get("sha") == self.sha
                                and current.get("object", {}).get("type") == "commit")
        return self._claim_verified

    def merge_once(self, *, pr, head):
        if (pr, head) != (PR, HEAD):
            raise ValueError("unexpected merge target")
        if (self.authority is None or not self._claim_verified or self._attempt_consumed
                or self.authenticate_candidate() != EXPECTED or not self.gates_ok()):
            raise OSError("no current authorization to transmit")

        # The shared authority must hold its ordering boundary until the actual transport
        # begins. It must accept/confirm all revocations through that same boundary.
        # No live authority is installed by publishing this module.
        with self.authority.authorize_transmission(EXPECTED) as allowed:
            if (allowed is not True or self._attempt_consumed
                    or self.approval_is_current() is not True):
                raise OSError("no current authorization to transmit")
            self._attempt_consumed = True
            status, body = self.transport("PUT", ROOT + "/pulls/3/merge", self.write_token,
                                          {"sha": HEAD, "merge_method": "merge"})
        if status != 200 or body.get("merged") is not True:
            raise OSError("merge outcome requires reconciliation")

    def reconcile(self):
        p = self.get(ROOT + "/pulls/3")
        sha = p.get("merge_commit_sha", "")
        if not (p.get("merged") is True and (p.get("merged_by") or {}).get("login")
                == self.app_slug + "[bot]" and isinstance(sha, str)
                and re.fullmatch(r"[a-f0-9]{40}", sha)):
            return None
        commit = self.get(ROOT + "/git/commits/" + sha)
        branch = self.get(ROOT + "/git/ref/heads/" + TARGET)
        if (commit.get("tree", {}).get("sha") == TREE
                and [c.get("sha") for c in commit.get("parents", [])] == [BASE, HEAD]
                and branch.get("object", {}).get("sha") == sha):
            return sha
        return None
