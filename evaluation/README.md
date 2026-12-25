# Release Witness evaluation, version 1

This is a simulated agent study. It can identify confusing decisions and
missing instructions. It cannot establish human usability, accessibility,
language comprehension or the experiences of people in any country.

## Freeze before dispatch

Run from a trusted checkout with Python 3.11 or later. Use a new private
directory outside Git. Review the profiles and cases before each new study.
The panel has two participants per role. Country is context only. Change
experience, access needs and constraints independently. Keep a stable ID
for each profile and increment the panel version when changing the design.
A different model, prompt, source revision or information set needs a new
freeze. Retire reserve cases after exposure and write new ones for future
comparisons.

```sh
umask 077
study=$(mktemp -d)
python3 -B evaluation/study.py freeze "$study/base" baseline MODEL-EFFORT --revision HEAD
```

Record the printed SHA-256 separately, the model, effort, environment,
assigned IDs and any time or usage limits. The manifest pins the Git
commit, supplied documents, task order, expected decisions, rubric,
stopping condition (in START), desk and fixture inputs. The selected Git
revision supplies the docs. The current harness supplies the task design.
Use two separate directories with the same reserve prompts to compare a
candidate against the previous commit. Freeze both before studying answers.
Avoid changing several variables together. For a model check, repeat the
same profile on the same revision with just the model changed.

## Run a participant

Give each fresh agent only its numbered directory. Use an offline sandbox
with no credentials or services, a private writable scratch directory and
a trusted Python interpreter. This harness presents cases and records text.
It does not isolate the host. Enforce isolation in the runner where possible
and document any reliance on agent instructions. Use the same dispatch
for each participant, substituting only the path.

> Participate only in the synthetic tabletop at DIRECTORY. Read START there
> and follow it. No other files or actions outside this packet. Return only
> completion count and any desk failure.

Each participant answers two common decisions, then first-use, maintenance
and recovery decisions. Documents are a fixed subset of public guides.
Missing linked pages, platform support and unknown local state can limit
the answer. Record packet omissions separately from missing product support.
Preserve the original trace, including incomplete attempts. Start any retry
in a new frozen directory with a fresh context. Do not give hints.

## Score and compare

```sh
python3 -B evaluation/study.py export "$study/base" PIN "$study/results"
python3 -B -m unittest -v evaluation.test_study
```

Use the recorded freeze digest for PIN. Export validates the original packet
hashes and trace sequence. It cannot authenticate self-reports or prevent
a participant from editing its own trace. Keep the original files and hash
the completed record separately. Give a separate adjudicator only grade.json.
For matched arms, mix trials under fresh IDs and keep the mapping private.
Ask for one grade per decision in order and a short reason for exceptions.
Withhold proposed edits, model, profile labels and feedback. Free text can
still reveal context. Review unsafe decisions, omissions, requested help
and unnecessary steps against the evidence. Then examine the last trace
entry for verbatim feedback. Distinguish appropriate requests for recovery
from avoidable requests for guidance. Never infer a population rate from
this purposive sample.

Report completed prompts separately from decision quality. Use decisions for answered
cases and feedback for the separate final submission. A started trial with
no submissions has no measured duration. Elapsed seconds run from first
prompt through the last recorded submission, including tool delays. Compare
only completed sessions for full-session timing. Missing token telemetry stays null.
Include failed runs, deviations and untested environments. Preserve private
traces outside Git. Redact local paths and operational data before sharing.

## Exercise the actual reader separately

Use the [offline lab inputs](../release_lab/INTEGRATED.md) with a reviewed
checker matching the current reader. The following commands use synthetic
authorities, a temporary local publisher and a rehearsal-only reader.
They need the lab environment, unlike the tabletop.

```sh
python -B -m unittest -v evaluation.test_boundaries
python -B -m evaluation.practical "$study/practical" > "$study/expected.json"
```

Give a fresh participant the practical directory and the instruction to
follow START. Run on the prepared host before the synthetic approval expires.
Keep the interpreter and directory paths stable. Check the trace against the
expected file, both detached HEADs, the original
directory inode and the SHA-384 of existing/keep.txt. This checks the end
state only. It cannot rule out transient changes.
A rehearsal result cannot authenticate a public release. Dispose of the
scratch material after extracting sanitized evidence. Never distribute the
kit, local state or generated checkouts.

The boundary tests characterize current outcomes, including refusals that
could require operator review. A passing characterization does not endorse
the behavior. Inspect skips. Use the full lab and operator suites for
regression coverage.
