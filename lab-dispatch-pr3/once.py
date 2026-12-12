"""Single-use controller core for the synthetic lab PR; no credentials here."""
from dataclasses import dataclass

REPOSITORY = 1493084499
PR = 3
TARGET = "estab119-lane-fixture-base"
HEAD = "d9d85b9e136e7b99b6e5a11d8dfcff460dd2bcab"
BASE = "a0818bd9ae0c8348674c4f90d6d4bbd9f122477f"
PREVIEW = "5aaafcaade1f2a02807b9275f16b8ca157d9c549"
TREE = "fb63af45f3d9d0de160b605e9b1c46fe97d4b154"
CLAIM = "refs/tags/estab119-lab-pr3-dispatch-claim-v1"


@dataclass(frozen=True)
class Binding:
    repository: int
    pr: int
    base_ref: str
    head: str
    base: str
    preview: str
    tree: str
    parents: tuple[str, str]


EXPECTED = Binding(REPOSITORY, PR, TARGET, HEAD, BASE, PREVIEW, TREE, (BASE, HEAD))


def run(port):
    """The port is laboratory-only; a claim is never a transmission or proof of one.

    The real port must provide durable create-if-absent; it must never delete the claim.
    A duplicate, missing ACK, mismatched claim, or any other ambiguity cannot authorize
    a merge. A later caller may reconcile with a GET, not retry the send.
    This code does not prove ordering with externally concurrent revocation.
    """
    if port.authenticate_candidate() != EXPECTED or port.gates_ok() is not True:
        return "blocked"
    try:
        created = port.create_immutable_claim(CLAIM)
    except OSError:
        return "claim-unknown-no-send"
    if created is not True:
        return "held-no-send"
    if port.authenticate_candidate() != EXPECTED or port.gates_ok() is not True:
        return "held-no-send"
    try:
        port.merge_once(pr=PR, head=HEAD)
    except OSError:
        return "reconcile-only"
    return "reconcile-only"
