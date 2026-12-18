"""Disposable hybrid Git signature controls for an installed kit."""

import base64
import os
import tempfile
from pathlib import Path

from . import gitpath


def main():
    ssh = Path(os.environ["LAB_SSH_KEYGEN"])
    project, version = "example-project", "v1.0.0"
    with tempfile.TemporaryDirectory(prefix="kit-hybrid-") as scratch:
        root = Path(scratch)
        repo, entry = gitpath.make_fixture(root / "fixture", project, version, ssh)
        gitpath.checkout(repo, root / "accepted", project, entry, ssh)

        # Use a different, well-formed encoded key so denial still exercises
        # hybrid verification with the exact same approved tag and commit.
        label, encoded = entry["signer"].split()
        key = bytearray(base64.b64decode(encoded))
        key[-1] ^= 1
        entry["signer"] = label + " " + base64.b64encode(key).decode("ascii")
        destination = root / "refused"
        try:
            gitpath.checkout(repo, destination, project, entry, ssh)
        except gitpath.GitRejected as exc:
            if "rejected -Y" not in str(exc) or destination.exists():
                raise
        else:
            raise ValueError("installed checker accepted an unauthorized hybrid signer")
    print("hybrid signature accepted; unauthorized hybrid signer refused")


if __name__ == "__main__":
    main()
