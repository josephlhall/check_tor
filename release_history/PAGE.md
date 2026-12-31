# Review the renewal history page

`page.render(history)` produces one HTML document from the [offline reporter](README.md).
Its inputs are the saved observations and the reporter’s pinned public metadata
origin. The page makes no requests on load. A visitor can choose to follow
links to the independent reader, the essay or a specific public object.

## Local example

Use the [lab environment](../release_lab/README.md#reproduce-the-exercise).
From the repository root, run this example with a new output directory
outside the checkout. It uses disposable signatures and synthetic dates.
The example addresses deliberately end in `.invalid`. Fresh keys change
the fingerprints from run to run. Rendering a given observation is deterministic.

```sh
preview=$(mktemp -d) &&
python -B - "$preview/history.html" <<'PY'
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from release_lab.test_history_report import Scenario
from release_lab.records import DAY
from release_history.page import render

with TemporaryDirectory() as folder:
    scenario = Scenario(folder)
    scenario.record()
    scenario.advance(7 * DAY)
    scenario.record()
    Path(sys.argv[1]).write_text(render(scenario.history), encoding="utf-8")
PY
printf '%s\n' "$preview/history.html"
```

Run `python -B -m unittest release_lab.test_history_page -v`. Open the
example offline with JavaScript disabled. Check the network log for automatic
requests. Tab through the guide, essay, reader and evidence controls. Expand
the first evidence section with Enter, tab to its policy link and return
with Shift-Tab. Space should close the section. At 320 CSS pixels, check that
the fingerprint wraps and can be selected in full. Check both light and dark
appearances. Verify that a cached copy still gives absolute dates, cautions
about withdrawals and directs visitors to the reader.

The observation time belongs to the reporter. The signed approval time
and both expirations describe the policy and its supporting evidence.
A failed refresh leaves prior entries dated as before. A suspended report
suppresses comparisons for inspection. A production job must withhold
publication on failure. The reporter cannot determine whether someone
else has a cached page or a remembered hold.

## Proposed essay link

After the first-renewal paragraph in
[My Tuesday morning renewal ritual](https://verify.josephhall.org/how-it-works/#renewal),
link the words **renewal history** in this sentence.

> You can follow those decisions in the **renewal history**, where you’ll
> find the policies we compared, what changed and when we checked them.

Leave the destination unset until isolated hosting and independent withdrawal
have been qualified. A normal link keeps that site out of the installation
path. No guide edit or weekly deployment is needed to refresh the history.
