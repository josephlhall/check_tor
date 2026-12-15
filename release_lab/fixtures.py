"""Disposable fixture authority. Never distribute private keys or use real accounts."""

from pathlib import Path

from securesystemslib.signer import CryptoSigner

from . import contract as c
from . import tufpath
from .client import Client, Source, Trust

DAY = 86400
TUESDAY = 1799766000  # 2027-01-12 15:00 UTC


def pair():
    return (CryptoSigner.generate_ed25519(),
            CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1"))


def measurements(ssh: Path):
    folder = Path(__file__).parent
    files = {name: c.digest((folder / name).read_bytes()) for name in
             ("__init__.py", "contract.py", "client.py", "journal.py", "gitpath.py", "tufpath.py")}
    return {"ssh": c.digest(ssh.read_bytes()), "verifier": c.digest(c.encode(files)),
            "instructions": c.digest((folder / "README.md").read_bytes())}


class Authority:
    """Separate keys per role. Colocated only inside the offline simulation."""

    def __init__(self, project, signers, tools, generation=1, jobs=("linux", "macos")):
        self.keys, anchor = tufpath.make_roles(TUESDAY)
        self.stops, self.recovery = pair(), pair()
        self.profile = dict(
            kind="profile-v1", project=project, generation=generation,
            metadata_origin=f"https://metadata.{project}.invalid",
            git_origin=f"https://git.{project}.invalid/source",
            jobs=list(jobs), signers=list(signers), lifetime=9 * DAY,
            tools=tools, anchor=c.digest(anchor), stop=c.grants(self.stops),
            recovery=c.grants(self.recovery))
        raw = c.encode(self.profile)
        self.trust = Trust(project, c.digest(raw), raw, anchor)
        self.stop = c.seal(self.body("stop"), self.stops)

    def body(self, role):
        return dict(kind=role + "-v1", project=self.trust.project,
                    generation=self.profile["generation"], profile=self.trust.pin)

    def client(self, home):
        return Client(home, self.trust, self.profile["tools"])

    def policy(self, entries, now=TUESDAY, previous=None, denied=()):
        return dict(kind="policy-v1", project=self.trust.project,
                    generation=self.profile["generation"],
                    revision=previous["revision"] + 1 if previous else 1,
                    approved=now, expires=now + self.profile["lifetime"],
                    previous=c.digest(c.encode(previous)) if previous else None,
                    releases=entries, denied=sorted(denied))

    def source(self, policy, notice=None):
        files = tufpath.publish(self.keys, policy["revision"], c.encode(policy),
                                policy["approved"])
        return Source(self.profile["metadata_origin"], files, notice)

    def checkpoint(self, previous, replacement, fresh, disputed=None):
        record = self.body("recovery")
        record.update(disputed=c.digest(c.encode(disputed)) if disputed else None,
                      incident=c.digest(c.encode(self.body("stop"))),
                      predecessor=c.digest(c.encode(previous)),
                      replacement=replacement.trust.pin, policy=c.digest(c.encode(fresh)))
        return c.seal(record, self.recovery)
