"""Render a dated, self-contained history from the reporter's private output."""

from datetime import datetime, timezone
from html import escape

from release_lab import contract as c

from .report import WINDOW

GUIDE = "https://verify.josephhall.org/check_tor/"
ESSAY = "https://verify.josephhall.org/how-it-works/"
MONTHS = "January February March April May June July August September October November December".split()

STYLE = """
:root{color-scheme:light dark;--bg:#fff;--text:#18283a;--ink:#173b6c;--rule:#cfdbe2;
 --muted:#465d70;--block:#f2f6fa;--warn:#793909;--tint:#fff1de}
@media(prefers-color-scheme:dark){
 :root{--bg:#101920;--text:#e6eef4;--ink:#bcecd6;--rule:#40525f;
 --muted:#b1c6d4;--block:#1d2b36;--warn:#ffdcab;--tint:#422c17}}
body{margin:auto;padding:clamp(1rem,5vw,3rem) 1.2rem 5rem;max-width:46rem;
 background:var(--bg);color:var(--text);font:1.04rem/1.6 system-ui,sans-serif;overflow-wrap:anywhere}
header,nav{display:flex;align-items:center;gap:.3rem 1.15rem;flex-wrap:wrap}
header{justify-content:space-between;padding-bottom:1rem;border-bottom:1px solid var(--rule)}
header strong,a,summary,h1,h2{color:var(--ink)}
h1,h2{line-height:1.23;letter-spacing:-.025em;text-wrap:balance}
h1{font-size:clamp(1.95rem,5vw,2.6rem);margin:1.5rem 0 .75rem}
h2{font-size:1.5rem;margin:.3rem 0 .75rem}
p{margin:.8rem 0;text-wrap:pretty}
a{text-underline-offset:.18em}
nav a{font-size:.96rem;padding:.5rem 0}
:focus-visible{outline:3px solid var(--ink);outline-offset:3px}
aside{color:var(--warn);background:var(--tint);padding:.7rem 1rem;margin:1rem 0}
article,footer{border-top:1px solid var(--rule);margin-top:1.5rem;padding-top:1.25rem}
small,footer,dt{color:var(--muted);font-size:.94rem}
small,summary{font-weight:620}
summary{cursor:pointer;padding:.6rem 0}
dl{margin:0;background:var(--block);border-radius:.45rem;padding:.95rem;
 display:grid;grid-template-columns: max-content 1fr;gap:.4rem 1.3rem}
dd{margin:0;font-variant-numeric:tabular-nums}
code{font: .92em/1.55 ui-monospace,Menlo,Consolas,monospace;user-select:all}
@media(max-width:40rem){
 body{padding-inline:1rem}dl{display:block}dd+dt{margin-top:.6rem}nav{gap:0 .9rem}}
@media print{body{font-size:11pt}article{break-inside:avoid}nav{display:none}summary{padding:0}}
"""


def _time(seconds, *, day=False):
    d = datetime.fromtimestamp(seconds, timezone.utc)
    date = f"{MONTHS[d.month - 1]} {d.day}, {d.year}"
    text = date if day else f"{date} at {d:%H:%M:%S} UTC"
    return f'<time datetime="{d:%Y-%m-%dT%H:%M:%SZ}">{text}</time>'


def _list(versions):
    items = [escape(v) for v in versions]
    if len(items) < 3:
        return " and ".join(items)
    return ", ".join(items[:-1]) + ", and " + items[-1]


def _renewal(row):
    n = row["revision"]
    active = [v for v in row["versions"] if v not in row["denied"]]
    if active:
        title = {1: "the same release", 2: "the same two releases"}.get(
            len(active), f"the same {len(active)} releases")
        heading = "Approval renewed for " + title
        text = f"Revision {n} carried forward approval for {_list(active)}."
    else:
        heading = "All releases remained withdrawn"
        text = f"Revision {n} retained every withdrawal."
    if row["covered"]:
        text += (f" Both policies identify the same source code and the same signed Git Bolt "
                 f"record{'s' if len(row['covered']) > 1 else ''} for {_list(row['covered'])}.")
    old, new = row["prior_deadline"], row["deadline"]
    if new == old:
        text += f" The earliest expiration stayed at {_time(new)}."
    else:
        dates = old // 86400 != new // 86400
        text += (f" The earliest expiration moved from {_time(old, day=dates)} "
                 f"to {_time(new, day=dates)}.")
    return heading, text


def _account(row, suspended):
    n, decision = row["revision"], row["decision"]
    if suspended:
        return "Policy on record", "Comparisons are suspended pending reconciliation."
    if decision == "renewed":
        return _renewal(row)
    if decision == "changed":
        parts = []
        if row["withdrawn"]:
            parts.append(f"Revision {n} withdrew approval for {_list(row['withdrawn'])}.")
        if row["added"]:
            parts.append(f"The policy added {_list(row['added'])}.")
        for name, text in (("kit", "The verification kit changed."),
                           ("locations", "The kit download locations changed."),
                           ("commitments", "The list of signed Git Bolt history records changed.")):
            if name in row["changes"]:
                parts.append(text)
        return ("Approval withdrawn" if row["withdrawn"] else "Installation policy changed",
                " ".join(parts))
    if decision == "gap":
        return "Gap in the record", (f"We missed at least one revision before revision {n}, "
                                     "so we can’t say what changed at this step.")
    if decision == "authority":
        return "New trust root", "The reporter verified this policy under a different set of root metadata."
    if decision == "initial":
        return "First observation", f"This record begins with revision {n}."
    return "Policy observed", f"The reporter verified revision {n}."


def _evidence(row, origin):
    n, digest, root = row["revision"], row["fingerprint"], row["root"]
    c.integer(n)
    c.integer(root)
    c.matches(digest, c.HEX, "policy fingerprint")
    files = [("Policy", digest + ".policy")] + [
        (role.title(), f"{n}.{role}.json") for role in ("timestamp", "snapshot", "targets")]
    if root > 1:
        files.append((f"Root {root}", f"{root}.root.json"))
    links = "".join(f'<a href="{escape(origin)}/{name}">{label}</a>' for label, name in files)
    return f"""<details><summary>Evidence for revision {n}</summary>
<dl>
<dt>Approval recorded in the policy</dt><dd>{_time(row["approved"])}</dd>
<dt>First observed by the reporter</dt><dd>{_time(row["observed"])}</dd>
<dt>Policy expiration</dt><dd>{_time(row["expires"])}</dd>
<dt>Earliest expiration</dt><dd>{_time(row["deadline"])}</dd>
<dt>Policy SHA-256</dt><dd><code>{digest}</code></dd>
<dt>Trusted root version</dt><dd>{root}</dd>
</dl>
<nav aria-label="Public files for revision {n}">{links}</nav></details>"""


def _entry(row, origin, suspended):
    n = row["revision"]
    heading, text = _account(row, suspended)
    if suspended or row["decision"] not in ("renewed", "changed"):
        active = [v for v in row["versions"] if v not in row["denied"]]
        if active:
            text += f" The policy recorded approval for {_list(active)}."
    prior_denials = [v for v in row["denied"] if suspended or v not in row.get("withdrawn", [])]
    if prior_denials:
        text += f" The policy listed {_list(prior_denials)} as withdrawn."
    if row["deadline"] < row["expires"]:
        text += (f" The signed files that authenticate this policy set an earlier limit "
                 f"on {_time(row['deadline'])}. The policy itself expires on {_time(row['expires'])}.")
    if not suspended and row["decision"] in ("renewed", "changed"):
        note = f"We compared revisions {n - 1} and {n} on {_time(row['observed'])}."
    else:
        note = f"First observed on {_time(row['observed'])}."
    return f"""<article>
<small>{_time(row["approved"], day=True)} · Revision {n}</small>
<h2>{heading}</h2>
<p>{text}</p>
<p>{note}</p>
{_evidence(row, origin)}
</article>"""


def render(history):
    """Use only the local reporter and its independently pinned metadata origin."""
    data = history.report()
    origin = history.authority.trust.metadata_origin
    c.require(origin == history.profile["metadata_origin"], "wrong evidence origin")
    c.matches(origin, r"https://[a-z0-9.-]+(?:/[a-zA-Z0-9_-]+)*", "evidence origin")
    example = origin.split("/")[2].endswith(".invalid")
    c.require(data["project"] == "check-tor" or example, "wrong project")
    notice = ("<aside>Fictional example. The dates and releases are for illustration. "
              "The evidence links use reserved example addresses.</aside>" if example else "")
    if data["suspended"]:
        notice += "<aside>Verification stopped. The record may be incomplete or in conflict.</aside>"
    if data["warning"]:
        notice += f"<p>A check that began on {_time(data['warning'])} failed.</p>"
    if data["checked"]:
        notice += ("<p>A separate computer checks the signed installation policies and records "
                   "what changed. The last successful check recorded on this page was on "
                   f"{_time(data['checked'])}.</p>")
    else:
        notice += "<p>No policy has been authenticated for this report.</p>"
    entries = "\n".join(_entry(row, origin, data["suspended"])
                        for row in reversed(data["rows"][-WINDOW:]))
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Renewal history for check_tor · Release Witness</title>
<style>{STYLE}</style></head>
<body>
<header><strong>Release Witness</strong><nav aria-label="Release Witness">
<a href="{GUIDE}">Installation guide</a><a href="{ESSAY}#renewal">How it works</a></nav></header>
<main>
<h1>Renewal history for check_tor</h1>
<p>I review each release of check_tor when I publish it. On Tuesday mornings, I sign a new
installation policy that carries forward my earlier approvals unless I’ve found a reason
to withdraw one. Each renewal lasts up to nine days, giving me roughly two days of
flexibility (for example, if I’m busy the following Tuesday).</p>
{notice}
<p>A later decision, including a withdrawal, may not yet appear here.
Before installing check_tor, <a href="{GUIDE}">run the reader</a>.</p>
{entries}
</main>
<footer>
<h2>How to read the evidence</h2>
<p>This page shows up to 52 observed revisions, newest first. All dates use UTC.
The approval date comes
from the signed policy. The computer that checks the public files supplies the
observation and comparison times. Checking the same policy again only updates the
last successful check.</p>
<p>A release can still appear in a policy after approval has been withdrawn.
If your reader remembers a hold, keep your reader history and stop.
Neither this page nor a later normal DNS response can clear that hold.</p>
<p>A Git Bolt record identifies the commits behind a release.
The reporter compares the exact references to those records. The reader verifies
the history itself and checks for emergency withdrawals.</p>
<p>The reader starts with a trusted root and uses signed files from
<a href="{ESSAY}#tuf">The Update Framework</a> to authenticate each policy.
The first expiration among the policy, root, targets, snapshot and timestamp
limits how long that evidence can be used. A withdrawal can take effect sooner.</p>
</footer></body></html>
"""
