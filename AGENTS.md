# Repository instructions

These repository instructions supplement the global Codex working agreements
in `~/.codex/AGENTS.md`. Keep general workflow there and only `check_tor`-specific
rules here.

Treat `targets.txt`, everything under `scans/`, and `*.private.txt` as sensitive
operational data, not test fixtures. Unless a task explicitly concerns that
data, do not inspect, modify, use in tests, expose in output, or force-add it.
Never commit it. Use `targets-EXAMPLE.txt` or temporary files for testing.

Use the deterministic offline suites under `tests/` for routine verification.
Do not start Tor or run the live scanner against any target file unless the task
explicitly requires live measurement.

Keep raw measurement-validation artifacts—including JSONL, screenshots,
browser notes, cookies, session data, and observed IP addresses—outside the
repository. Only protocols, sanitized aggregate findings, and deliberately
public case descriptions may be committed. When scanner changes materially
affect the measurement model or protocol, keep `MEASUREMENT-VALIDATION.md`
accurate and distinguish hypotheses and planned methods from established
findings.

Write public documentation, help, and examples for readers who have access only
to this repository. Explain research context using reviewed public facts or
synthetic examples. Avoid unexplained downstream project/study names and private
links, paths, or operational details. Preserve historical methods and distinguish
observations from proposed experiments.

The sole maintainer controls the source and release infrastructure. The goal
of post-quantum release signing is to let users authenticate a chosen release
independently of GitHub before running its code. Follow `RELEASING.md` for
production releases. A successful rehearsal does not authorize publication.

Use maintained libraries and tools for standardized cryptographic algorithms.
Check that signers and verifiers interoperate across supported versions and
that migrations preserve existing verification guarantees. Prefer procedures
one maintainer can sustain for distributing public keys independently of the
release host, rotating or revoking keys, and recovering after loss.

Use disposable keys and synthetic releases for offline correctness tests,
with published test vectors where applicable. Keep production signing
credentials and operations out of development and rehearsals. If a step is
blocked, identify the specific operation and reason, then continue independent
work within the authorized scope.
