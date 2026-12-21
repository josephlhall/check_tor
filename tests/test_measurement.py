"""Deterministic v2 measurement tests; all curl invocations are synthetic.

Each fake request atomically publishes separate files. Live readers never see
partial JSON, and scheduling assertions use independently observed process
intervals rather than the coordinator's own reported timestamps.
"""

import contextlib
import datetime
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "check_tor.zsh"
PREFLIGHT = "https://check.torproject.org/api/ip"
FAKE = r"""import json, os, re, signal, subprocess, sys, time
from pathlib import Path
from urllib.parse import urljoin
args = sys.argv[1:]
if "--version" in args:
    print("curl 8.7.1 synthetic offline fixture")
    sys.exit(0)
url = next((arg for arg in reversed(args) if arg.startswith(("https://", "http://"))), "")
if not url:
    sys.exit(90)
route = "tor" if "--socks5-hostname" in args else "direct"
logs = Path(os.environ["MEASUREMENT_TEST_LOG"])
def publish(path, value):
    # Readers glob only *.json; rename on the same filesystem publishes one
    # complete record. Tests can widen the incomplete-write interval on purpose.
    pending = path.with_suffix(".pending")
    encoded = json.dumps(value)
    delay = float(os.environ.get("MEASUREMENT_TEST_LOG_WRITE_DELAY", "0"))
    with pending.open("w") as destination:
        middle = len(encoded) // 2
        destination.write(encoded[:middle])
        if delay:
            destination.flush()
            time.sleep(delay)
        destination.write(encoded[middle:])
    pending.replace(path)

plan = json.loads(os.environ.get("MEASUREMENT_TEST_PLAN", "{}"))
previous = []
for path in logs.glob("*.start.json"):
    try:
        previous.append(json.loads(path.read_text()))
    except (OSError, ValueError):
        pass
number = sum(call["url"] == url and call["route"] == route for call in previous)
responses = plan.get(url + "|" + route, plan.get(url, [{}]))
response = responses[min(number, len(responses)-1)]
if url == "https://check.torproject.org/api/ip":
    responses = plan.get("preflight", [{}])
    response = responses[min(number, len(responses)-1)]
# Python 3.9 on macOS gives time.monotonic() a process-local epoch. Tests
# compare different fake-curl processes, so use the shared POSIX clock.
record = {"pid": os.getpid(), "url": url, "route": route,
          "start": time.clock_gettime(time.CLOCK_MONOTONIC),
          "args": args, "proxy_env": {key: os.environ.get(key) for key in
          ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "no_proxy")},
          "trust_env": os.environ.get("SSL_CERT_FILE")}
publish(logs / (str(os.getpid()) + ".start.json"), record)
if response.get("child"):
    child = subprocess.Popen([sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)"])
    publish(logs / (str(child.pid) + ".child.json"), {"pid": child.pid})
if response.get("release_file"):
    # Hold the first cohort until the test observes every configured worker.
    # Startup speed must not decide whether their intervals overlap.
    deadline = time.monotonic() + 10
    while not Path(response["release_file"]).exists():
        if time.monotonic() >= deadline:
            sys.exit(91)
        time.sleep(0.01)
time.sleep(response.get("delay", 0))
chain_headers = None
if "chain" in response:
    chain = response["chain"]
    limit = int(args[args.index("--max-redirs") + 1]) if "--max-redirs" in args else 0
    current, followed, contacts, chain_headers = url, 0, [], ""
    while True:
        contacts.append(current)
        item = chain[current]
        code = item.get("code", 200)
        headers = item.get("headers", "")
        if "location" in item:
            headers += "Location: " + item["location"] + "\r\n"
        chain_headers += item.get("prefix", "") + "HTTP/1.1 " + str(code) + "\r\n" + headers + "\r\n"
        location = re.search(r"(?im)^Location: *([^\r\n]*)", headers)
        response = dict(item, code=code, redirects=followed, final_url=current)
        if not 300 <= code < 400 or not location or "-L" not in args:
            break
        if followed >= limit:
            response["exit"] = 47
            response["error"] = "Maximum redirects followed"
            response["next_url"] = urljoin(current, location[1])
            break
        current = urljoin(current, location[1])
        followed += 1
    # Record contacts as the fake performs them, separately from reported
    # write-out fields. Tests assert the unvisited endpoint is absent here.
    record["contacts"] = contacts
    publish(logs / (str(os.getpid()) + ".contacts.json"), record)
code = response.get("code", 200)
body = response.get("body", "")
if response.get("body_bytes"):
    body = "x" * response["body_bytes"]
if url == "https://check.torproject.org/api/ip" and not response.get("raw_body"):
    body = '{"IsTor":' + ("false" if response.get("fail") else "true") + ',"IP":"192.0.2.123"}' + body
headers = chain_headers if chain_headers is not None else "HTTP/2 " + str(code) + "\r\n" + response.get("headers", "") + "\r\n"
if "-D" in args:
    Path(args[args.index("-D") + 1]).write_text(headers)
write_failed = False
if "-o" in args:
    try:
        with open(args[args.index("-o") + 1], "w") as destination:
            destination.write(body)
    except BrokenPipeError:
        write_failed = True
else:
    sys.stdout.write(body)
if "-w" in args and not response.get("omit_writeout"):
    writeout = args[args.index("-w") + 1]
    writeout = writeout.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")
    values = {"http_code": code, "num_redirects": response.get("redirects", 0),
              "time_appconnect": response.get("tls", "0.1"),
              "url_effective": response.get("final_url", url), "redirect_url": response.get("next_url", ""),
              "errormsg": response.get("error", "")}
    for name, value in values.items():
        writeout = writeout.replace("%{" + name + "}", str(value))
    sys.stdout.write(writeout)
record["end"] = time.clock_gettime(time.CLOCK_MONOTONIC)
publish(logs / (str(os.getpid()) + ".end.json"), record)
sys.exit(response.get("exit", 23 if write_failed else 0))
"""


class MeasurementTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="check-tor-v2-tests-")
        self.addCleanup(directory.cleanup)
        self.temp = Path(directory.name)
        self.bin = self.temp / "bin"
        self.bin.mkdir()
        # The CLI resolves python3 on PATH; keep it on the tested interpreter.
        (self.bin / "python3").symlink_to(sys.executable)
        self.logs = self.temp / "requests"
        self.logs.mkdir()
        self.scanner_tmp = self.temp / "scanner-tmp"
        self.scanner_tmp.mkdir()
        fake = self.bin / "curl"
        fake.write_text("#!" + sys.executable + "\n" + FAKE)
        fake.chmod(0o755)
        self.input = self.temp / "synthetic-targets.txt"
        self.input.write_text("alpha.example.test\n")
        self.environment = dict(
            os.environ,
            PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
            TMPDIR=str(self.scanner_tmp),
            MEASUREMENT_TEST_LOG=str(self.logs),
        )
        self.processes = []
        self.addCleanup(self.kill_processes)

    def kill_processes(self):
        # Failed assertions must not strand synthetic descendants. Requests have
        # coordinator-owned process groups; the test scanner has its own session.
        pids = []
        for path in self.logs.glob("*.start.json"):
            pids.append(json.loads(path.read_text())["pid"])
        for path in self.logs.glob("*.child.json"):
            pids.append(json.loads(path.read_text())["pid"])
        for pid in pids:
            try:
                group = os.getpgid(pid)
                if group != os.getpgrp():
                    os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for process in self.processes:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                process.communicate(timeout=3)
            except (ValueError, subprocess.TimeoutExpired):
                process.wait(timeout=3)

    def clear_logs(self):
        for path in self.logs.iterdir():
            path.unlink()

    def calls(self, phase="start"):
        return sorted(
            (
                json.loads(path.read_text())
                for path in self.logs.glob("*." + phase + ".json")
            ),
            key=lambda row: row["start"],
        )

    def curl_timeouts(self):
        timeouts = []
        for call in self.calls():
            args = call["args"]
            timeouts.append(args[args.index("--max-time") + 1])
        return timeouts

    def spawn(
        self,
        *arguments,
        targets=None,
        plan=None,
        env=None,
        input_path=None,
        scanner_path=None,
    ):
        if targets is not None:
            self.input.write_text("\n".join(targets) + "\n")
        environment = dict(
            self.environment, MEASUREMENT_TEST_PLAN=json.dumps(plan or {})
        )
        environment.update(env or {})
        process = subprocess.Popen(
            [
                shutil.which("zsh"),
                str(scanner_path or SCANNER),
                "--format",
                "jsonl-v2",
                *map(str, arguments),
                str(input_path or self.input),
            ],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.processes.append(process)
        return process

    def run_scan(self, *arguments, **kwargs):
        process = self.spawn(*arguments, **kwargs)
        stdout, stderr = process.communicate(timeout=20)
        records = self.parse(stdout)
        return process.returncode, records, stderr

    def parse(self, stdout):
        records = [json.loads(line) for line in stdout.splitlines()]
        for row in records:
            self.assertEqual(row["schema_version"], 2)
            self.assertIsInstance(row["type"], str)
        return records

    def select(self, records, kind, phase=None):
        return [
            row
            for row in records
            if row["type"] == kind and (phase is None or row.get("phase") == phase)
        ]

    def assert_clean(self):
        self.assertEqual(
            list(self.scanner_tmp.iterdir()), [], "owned request temporary files leaked"
        )

    def assert_accounting(self, records):
        end = self.select(records, "run_end")[-1]
        for phase in ("preflight", "target"):
            starts = self.select(records, "attempt_start", phase)
            completed = [
                row
                for row in self.select(records, "attempt_end", phase)
                if row["complete"]
            ]
            self.assertEqual(
                end["counts"][phase],
                {"issued": len(starts), "completed": len(completed)},
            )
        return end

    def wait_for_calls(self, minimum, process, timeout=5, children=0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if (
                len(self.calls()) >= minimum
                and len(list(self.logs.glob("*.child.json"))) >= children
            ):
                return
            if process.poll() is not None:
                break
            time.sleep(0.01)
        self.fail("scanner did not launch expected synthetic requests")

    def assert_no_owned_children(self):
        pids = [row["pid"] for row in self.calls()]
        pids += [
            json.loads(path.read_text())["pid"]
            for path in self.logs.glob("*.child.json")
        ]
        deadline = time.monotonic() + 3
        remaining = pids
        while time.monotonic() < deadline:
            remaining = []
            for pid in pids:
                try:
                    os.kill(pid, 0)
                    remaining.append(pid)
                except ProcessLookupError:
                    pass
            if not remaining:
                return
            time.sleep(0.02)
        self.fail("owned fake curl descendants survived: " + str(remaining))

    def test_lifecycle_identity_nulls_escaping_and_counts(self):
        label = 'caller "quote" \\ slash\tline\nnext'
        status, rows, error = self.run_scan(
            "--run-id",
            label,
            "--group-id",
            "group☃",
            targets=["  alpha.example.test  ", "http://beta.example.test/path?q=%22"],
        )
        self.assertEqual(status, 0, error)
        self.assertEqual(rows[0]["type"], "run_start")
        self.assertEqual(rows[-1]["type"], "run_end")
        execution = rows[0]["execution_id"]
        self.assertTrue(execution)
        for row in rows:
            self.assertEqual(
                (row["execution_id"], row["run_id"], row["group_id"]),
                (execution, label, "group☃"),
            )
        starts = self.select(rows, "attempt_start")
        ends = self.select(rows, "attempt_end")
        self.assertEqual(
            {r["attempt_id"] for r in starts}, {r["attempt_id"] for r in ends}
        )
        self.assertEqual(
            [r["global_order"] for r in starts], list(range(1, len(starts) + 1))
        )
        target = self.select(rows, "attempt_end", "target")
        self.assertEqual(
            [r["url"] for r in target],
            ["https://alpha.example.test", "https://beta.example.test/path?q=%22"],
        )
        self.assertEqual(target[0]["original_input"], "alpha.example.test")
        self.assertEqual(len({r["target_id"] for r in target}), 2)
        for row in target:
            self.assertIsNone(row["trial_id"])
            self.assertIsNone(row["pair_id"])
            self.assertIsNone(row["tor_verified"])
            self.assertEqual(row["verdict"], "PASS")
            self.assertEqual(row["http_status"], 200)
            self.assertGreaterEqual(row["duration_seconds"], 0)
            datetime.datetime.fromisoformat(row["started_at"].replace("Z", "+00:00"))
            datetime.datetime.fromisoformat(row["ended_at"].replace("Z", "+00:00"))
        self.assertNotIn("192.0.2.123", json.dumps(rows))
        preflight = self.select(rows, "attempt_end", "preflight")[0]
        self.assertIs(preflight["tor_verified"], True)
        self.assertEqual(preflight["http_status"], 200)
        self.assertEqual(preflight["redirect_count"], 0)
        self.assertEqual(preflight["final_url"], PREFLIGHT)
        self.assertEqual(preflight["curl_exit"], 0)
        self.assertIsNone(preflight["curl_error"])
        self.assertEqual(self.assert_accounting(rows)["state"], "complete")
        self.assert_clean()

    def test_sourced_detailed_main_preserves_caller_and_traps(self):
        output = self.temp / "sourced.jsonl"
        exit_marker = self.temp / "caller-exit"
        script = r"""
            source "$1"
            trap 'print -r -- preserved > "$4"' EXIT
            trap 'true' INT
            trap 'true' TERM
            before=$(trap)
            main --format jsonl-v2 "$2" > "$3" || exit 21
            after=$(trap)
            [[ "$before" == "$after" ]] || exit 22
            [[ $# == 4 && -n "$1" ]] || exit 23
            print -r -- caller-continued
        """
        result = subprocess.run(
            [
                shutil.which("zsh"),
                "-fc",
                script,
                "zsh",
                str(SCANNER),
                str(self.input),
                str(output),
                str(exit_marker),
            ],
            env=self.environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "caller-continued")
        self.assertEqual(exit_marker.read_text().strip(), "preserved")
        rows = self.parse(output.read_text())
        self.assertEqual(self.assert_accounting(rows)["state"], "complete")
        self.assert_clean()

    def test_default_retry_stops_and_conditional_control(self):
        scenarios = [
            ([{"code": 200}], 1, 0),
            ([{"code": 403}, {"code": 200}], 2, 0),
            ([{"code": 403}], 3, 1),
            ([{"code": 503}], 1, 0),
            ([{"exit": 60, "code": "000"}], 1, 0),
        ]
        for responses, tor_count, direct_count in scenarios:
            with self.subTest(responses=responses):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    plan={"https://alpha.example.test|tor": responses}
                )
                self.assertEqual(status, 0, error)
                calls = [row for row in self.calls() if row["url"] != PREFLIGHT]
                self.assertEqual(sum(r["route"] == "tor" for r in calls), tor_count)
                self.assertEqual(
                    sum(r["route"] == "direct" for r in calls), direct_count
                )
                self.assert_accounting(rows)
                self.assert_clean()

    def test_fixed_trials_preserve_all_native_verdicts(self):
        responses = [
            {"code": 200},
            {"exit": 60, "code": "000"},
            {"code": 503},
            {"exit": 28, "code": "000"},
            {"code": 200, "body": "Just a moment"},
        ]
        status, rows, error = self.run_scan(
            "--trials",
            5,
            "--control",
            "never",
            plan={"https://alpha.example.test": responses},
        )
        self.assertEqual(status, 0, error)
        ends = self.select(rows, "attempt_end", "target")
        self.assertEqual(
            [row["verdict"] for row in ends],
            ["PASS", "CERT", "WARN", "TIMEOUT", "CHALLENGE"],
        )
        self.assertEqual([row["trial_id"] for row in ends], [1, 2, 3, 4, 5])
        self.assertEqual(
            [row["http_status"] for row in ends], [200, None, 503, None, 200]
        )
        self.assertTrue(all(row["pair_id"] is None for row in ends))
        self.assertEqual(self.select(rows, "pair_end"), [])
        self.assert_accounting(rows)

    def test_target_and_trial_controls_have_honest_pairing(self):
        for scope, direct_count, pairs in [("target", 1, 0), ("trial", 3, 3)]:
            with self.subTest(scope=scope):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    "--trials", 3, "--control", "always", "--control-scope", scope
                )
                self.assertEqual(status, 0, error)
                ends = self.select(rows, "attempt_end", "target")
                self.assertEqual(
                    sum(r["route"] == "direct" for r in ends), direct_count
                )
                summaries = self.select(rows, "pair_end")
                self.assertEqual(len(summaries), pairs)
                if scope == "target":
                    self.assertTrue(all(row["pair_id"] is None for row in ends))
                for pair in summaries:
                    members = [row for row in ends if row["pair_id"] == pair["pair_id"]]
                    self.assertEqual(
                        {row["route"] for row in members}, {"tor", "direct"}
                    )
                    self.assertEqual(
                        set(pair["attempt_ids"].values()),
                        {row["attempt_id"] for row in members},
                    )
                    self.assertEqual(pair["state"], "complete")
                    self.assertEqual(pair["missing_routes"], [])
                self.assert_accounting(rows)

    def test_conditional_trial_controls_only_blocky_trials(self):
        responses = [
            {"code": 200},
            {"code": 403},
            {"exit": 60, "code": "000"},
            {"code": 429},
        ]
        status, rows, error = self.run_scan(
            "--trials",
            4,
            "--control",
            "conditional",
            "--control-scope",
            "trial",
            plan={"https://alpha.example.test|tor": responses},
        )
        self.assertEqual(status, 0, error)
        direct = [
            r
            for r in self.select(rows, "attempt_end", "target")
            if r["route"] == "direct"
        ]
        self.assertEqual([r["trial_id"] for r in direct], [2, 4])
        self.assertEqual(len(self.select(rows, "pair_end")), 2)

    def test_explicit_order_and_counterbalance_are_schedule_independent(self):
        for order in ("tor-first", "direct-first"):
            status, rows, error = self.run_scan(
                "--trials",
                2,
                "--control",
                "always",
                "--control-scope",
                "trial",
                "--order",
                order,
            )
            self.assertEqual(status, 0, error)
            routes = [r["route"] for r in self.select(rows, "attempt_start", "target")]
            self.assertEqual(
                routes,
                (["tor", "direct"] if order == "tor-first" else ["direct", "tor"]) * 2,
            )
        expected = None
        for workers in (1, 2, 4):
            self.clear_logs()
            status, rows, error = self.run_scan(
                "--trials",
                3,
                "--control",
                "always",
                "--control-scope",
                "trial",
                "--order",
                "counterbalanced",
                "--seed",
                23,
                "--workers",
                workers,
                targets=[
                    "alpha.example.test",
                    "beta.example.test",
                    "gamma.example.test",
                ],
            )
            self.assertEqual(status, 0, error)
            groups = {}
            for row in self.select(rows, "attempt_start", "target"):
                groups.setdefault(
                    (row["target_occurrence"], row["trial_id"]), []
                ).append(row["route"])
            if expected is None:
                expected = groups
            self.assertEqual(groups, expected)
            for (occurrence, trial), routes in groups.items():
                self.assertEqual(
                    routes,
                    ["tor", "direct"]
                    if (23 + occurrence - 1 + trial - 1) % 2 == 0
                    else ["direct", "tor"],
                )
            self.assertTrue(any(routes[0] == "tor" for routes in groups.values()))
            self.assertTrue(any(routes[0] == "direct" for routes in groups.values()))

    def test_invalid_combinations_fail_before_input_or_requests(self):
        invalid = [
            ("--trials", "0"),
            ("--trials", "101"),
            ("--workers", "0"),
            ("--workers", "33"),
            ("--start-gap", "nan"),
            ("--start-gap", "-1"),
            ("--max-partner-gap", "inf"),
            ("--trials", "2", "--circuits", "2"),
            ("--seed", "1"),
            ("--order", "counterbalanced", "--control", "always"),
            ("--order", "direct-first"),
            ("--control", "never", "--control-scope", "trial"),
            ("--control-scope", "trial"),
            ("--no-clearnet", "--control", "always"),
            ("--control", "never", "--max-partner-gap", "10"),
        ]
        fifo = self.temp / "must-not-open"
        os.mkfifo(fifo)
        for args in invalid:
            with self.subTest(args=args):
                process = self.spawn(*args, input_path=fifo)
                stdout, stderr = process.communicate(timeout=2)
                self.assertNotEqual(process.returncode, 0)
                self.assertEqual(self.calls(), [])
                self.assertNotIn("192.0.2.123", stdout + stderr)
        self.assert_clean()

    def test_userinfo_rejected_before_preflight_and_ipv6_supported(self):
        status, rows, error = self.run_scan(
            targets=["https://user:secret@alpha.example.test/"]
        )
        self.assertNotEqual(status, 0)
        self.assertEqual(self.calls(), [])
        self.assertNotIn("secret", json.dumps(rows) + error)
        status, rows, error = self.run_scan(
            "--control", "never", targets=["http://[2001:db8::1]:8443/path"]
        )
        self.assertEqual(status, 0, error)
        self.assertEqual(
            self.select(rows, "attempt_end", "target")[0]["url"],
            "https://[2001:db8::1]:8443/path",
        )

    def test_reproducible_routing_clears_ambient_proxy_but_keeps_trust(self):
        environment = {
            key: "http://ambient.example.test:9876"
            for key in (
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
            )
        }
        environment.update(
            NO_PROXY="*", no_proxy="*", SSL_CERT_FILE="/synthetic/trust.pem"
        )
        status, rows, error = self.run_scan(
            "--trials", 1, "--control", "always", env=environment
        )
        self.assertEqual(status, 0, error)
        for call in self.calls():
            self.assertTrue(
                all(value in (None, "") for value in call["proxy_env"].values())
            )
            self.assertEqual(call["trust_env"], "/synthetic/trust.pem")
        for row in self.select(rows, "attempt_start"):
            self.assertEqual(row["routing"]["mode"], "guaranteed")
        direct = [r for r in self.calls() if r["route"] == "direct"][0]
        self.assertIn("--noproxy", direct["args"])
        self.clear_logs()
        status, rows, error = self.run_scan(env=environment)
        self.assertEqual(status, 0, error)
        self.assertTrue(
            all(
                row["routing"]["mode"] == "inherited_unknown"
                for row in self.select(rows, "attempt_start")
            )
        )
        self.assertTrue(any(call["proxy_env"]["HTTPS_PROXY"] for call in self.calls()))

    def test_preflight_options_preserve_inherited_routing(self):
        environment = {
            "HTTPS_PROXY": "http://ambient.example.test:9876",
            "NO_PROXY": "*",
        }
        for options, policy, timeout in (
            (("--preflight-retry", "none"), "none", 20),
            (("--preflight-retry", "transient"), "transient", 20),
            (("--timeout-preflight=00001",), "none", 1),
        ):
            with self.subTest(options=options):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    *options, env=environment
                )
                self.assertEqual(status, 0, error)
                self.assertEqual(rows[0]["settings"]["preflight_retry"], policy)
                self.assertEqual(self.curl_timeouts(), [str(timeout), "180"])
                starts = self.select(rows, "attempt_start")
                self.assertEqual([row["phase"] for row in starts], ["preflight", "target"])
                for row in starts:
                    self.assertEqual(row["routing"]["mode"], "inherited_unknown")
                for call in self.calls():
                    self.assertNotIn("--noproxy", call["args"])
                    for key, value in environment.items():
                        self.assertEqual(call["proxy_env"][key], value)

    def test_late_pair_uses_observed_start_gap(self):
        status, rows, error = self.run_scan(
            "--trials",
            1,
            "--control",
            "always",
            "--control-scope",
            "trial",
            "--max-partner-gap",
            "0.02",
            plan={"https://alpha.example.test|tor": [{"delay": 0.08}]},
        )
        self.assertEqual(status, 0, error)
        pair = self.select(rows, "pair_end")[0]
        self.assertEqual(pair["late"], True)
        self.assertGreaterEqual(pair["observed_start_gap_seconds"], 0.08)

    def test_workers_overlap_and_duplicate_hostnames_serialize(self):
        targets = [
            "alpha.example.test",
            "ALPHA.EXAMPLE.TEST.:8443/second",
            "beta.example.test",
            "gamma.example.test",
            "delta.example.test",
        ]
        for workers in (1, 2, 4):
            with self.subTest(workers=workers):
                self.clear_logs()
                release = self.temp / ("overlap-release-" + str(workers))
                plan = {
                    "https://" + target: [{"release_file": str(release)}]
                    for target in targets
                }
                process = self.spawn(
                    "--workers",
                    workers,
                    "--control",
                    "never",
                    targets=targets,
                    plan=plan,
                )
                try:
                    self.wait_for_calls(workers + 1, process)  # plus preflight
                finally:
                    release.touch()
                stdout, error = process.communicate(timeout=20)
                rows = self.parse(stdout)
                self.assertEqual(process.returncode, 0, error)
                intervals = [r for r in self.calls("end") if r["url"] != PREFLIGHT]
                self.assertEqual(len(intervals), 5)
                maximum = max(
                    sum(
                        other["start"] <= row["start"] < other["end"]
                        for other in intervals
                    )
                    for row in intervals
                )
                self.assertLessEqual(maximum, workers)
                self.assertEqual(maximum, workers)
                duplicates = [
                    r
                    for r in intervals
                    if urlsplit(r["url"]).hostname.lower().rstrip(".")
                    == "alpha.example.test"
                ]
                self.assertLessEqual(duplicates[0]["end"], duplicates[1]["start"])
                self.assertEqual(
                    len(
                        {row["target_id"] for row in self.select(rows, "bundle_start")}
                    ),
                    5,
                )
                self.assert_accounting(rows)
                self.assert_clean()

    def test_global_start_gate_includes_preflight_and_all_routes(self):
        gap = 0.06
        status, rows, error = self.run_scan(
            "--workers",
            4,
            "--trials",
            2,
            "--control",
            "always",
            "--control-scope",
            "trial",
            "--start-gap",
            gap,
            targets=["alpha.example.test", "beta.example.test"],
        )
        self.assertEqual(status, 0, error)
        starts = self.select(rows, "attempt_start")
        actual = self.calls()
        self.assertEqual(len(starts), 9)
        self.assertEqual(len(actual), 9)

        def seconds(row):
            return datetime.datetime.fromisoformat(
                row["started_at"].replace("Z", "+00:00")
            ).timestamp()

        for left, right in zip(starts, starts[1:]):
            self.assertGreaterEqual(seconds(right) - seconds(left), gap - 0.003)
        # Process startup jitter is independent of the coordinator invocation
        # boundary; allow 40ms while still detecting an unpaced worker burst.
        for left, right in zip(actual, actual[1:]):
            self.assertGreaterEqual(right["start"] - left["start"], gap - 0.04)

    def test_output_completion_order_is_independent_of_input_order(self):
        status, rows, error = self.run_scan(
            "--workers",
            2,
            "--control",
            "never",
            targets=["slow.example.test", "fast.example.test"],
            plan={"https://slow.example.test": [{"delay": 0.25}]},
        )
        self.assertEqual(status, 0, error)
        ends = self.select(rows, "attempt_end", "target")
        self.assertEqual([r["target_occurrence"] for r in ends], [2, 1])
        self.assert_accounting(rows)

    def test_preflight_without_writeout_keeps_unavailable_metadata_null(self):
        status, rows, error = self.run_scan(
            plan={"preflight": [{"omit_writeout": True}]}
        )
        self.assertEqual(status, 0, error)
        preflight = self.select(rows, "attempt_end", "preflight")[0]
        self.assertIs(preflight["tor_verified"], True)
        self.assertIs(preflight["complete"], True)
        for key in ("http_status", "redirect_count", "final_url", "curl_error"):
            self.assertIsNone(preflight[key])
        self.assertEqual(preflight["curl_exit"], 0)
        self.assert_accounting(rows)
        self.assert_clean()

    def test_preflight_failure_is_accounted_without_target_requests(self):
        status, rows, error = self.run_scan(plan={"preflight": [{"fail": True}]})
        self.assertNotEqual(status, 0)
        self.assertIn("Tor preflight failed", error)
        self.assertEqual([r["url"] for r in self.calls()], [PREFLIGHT])
        end = self.assert_accounting(rows)
        self.assertEqual(end["state"], "error")
        self.assertEqual(end["counts"]["target"], {"issued": 0, "completed": 0})
        self.assertEqual(
            self.select(rows, "attempt_end", "preflight")[0]["tor_verified"], False
        )
        self.assert_clean()

    def run_preflight_engine(self, plan, *options, cancel_wait=False, cleanup_failure=False):
        specification = importlib.util.spec_from_file_location(
            "preflight_subject", ROOT / "check_tor_measure.py"
        )
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        records, launches, waits = [], [], []
        offset = [0.0]
        monotonic = time.monotonic

        class CaptureWriter:
            failed = False
            def __init__(self, common):
                self.common = common
            def emit(self, kind, **fields):
                records.append(dict(self.common, type=kind, **fields))
            def restore(self):
                pass

        environment = dict(self.environment, MEASUREMENT_TEST_PLAN=json.dumps(plan))
        with mock.patch.dict(os.environ, environment), mock.patch.object(coordinator, "Writer", CaptureWriter):
            engine = coordinator.Engine(
                coordinator.arguments(["--preflight-retry", "transient", *options, str(self.input)]),
                coordinator.load_targets(self.input),
            )
            read_ready, launch = engine.read_ready, engine.launch
            def ready(wait=0.02):
                if engine.active:
                    return read_ready(wait)
                waits.append(wait)
                if cancel_wait:
                    coordinator.CANCELLED = signal.SIGTERM
                offset[0] += wait
                return False
            def launch_record(bundle=None):
                issued = launch(bundle)
                if issued:
                    launches.append(("target" if bundle else "preflight", engine.last_launch))
                return issued
            rmtree = shutil.rmtree
            def remove(path, *args, **kwargs):
                if cleanup_failure and Path(path).parent == Path(engine.temp.name) and Path(path).name == "1":
                    raise OSError("synthetic cleanup failure")
                return rmtree(path, *args, **kwargs)
            with mock.patch.object(coordinator.time, "monotonic", lambda: monotonic() + offset[0]), \
                 mock.patch.object(engine, "read_ready", ready), \
                 mock.patch.object(engine, "launch", launch_record), \
                 mock.patch.object(coordinator.shutil, "rmtree", remove):
                status = engine.run()
        self.assert_clean()
        self.assert_no_owned_children()
        return status, records, launches, waits

    def test_preflight_retry_recovers_and_accounts_each_attempt(self):
        status, rows, launches, waits = self.run_preflight_engine(
            {"preflight": [{"exit": 35, "code": "000"}, {}]},
            "--control", "never", "--start-gap", "20", "--timeout-preflight", "61",
        )
        self.assertEqual(status, 0)
        self.assertEqual([phase for phase, _ in launches], ["preflight", "preflight", "target"])
        self.assertTrue(all(b[1] - a[1] >= 20 for a, b in zip(launches, launches[1:])))
        preflights = self.select(rows, "attempt_end", "preflight")
        self.assertEqual([r["tor_verified"] for r in preflights], [False, True])
        self.assertEqual([r["preflight_retryable"] for r in preflights], [True, False])
        self.assertEqual([r["preflight_reason"] for r in preflights], ["transport_failure", "verified"])
        self.assertEqual(len({r["attempt_id"] for r in preflights}), 2)
        for row in self.select(rows, "attempt_start", "preflight") + preflights:
            self.assertEqual(row["requested_timeout"], 61)
        for row in preflights:
            self.assertTrue(row["started_at"])
            self.assertTrue(row["ended_at"])
            self.assertIsNone(row["trial_id"])
            self.assertIsNone(row["pair_id"])
        self.assertEqual(rows[0]["planned"]["preflight_requests"], 3)
        settings = rows[0]["settings"]
        self.assertEqual(settings["timeout_preflight"], 61)
        self.assertEqual(settings["request_profile"]["preflight_timeout"], 61)
        self.assertEqual(settings["preflight_retry_delays"], [15, 30])
        end = self.assert_accounting(rows)
        self.assertEqual(end["counts"]["preflight"], {"issued": 2, "completed": 2})
        self.assertEqual(end["verdict_counts"], {"tor": {"PASS": 1}, "direct": {}})
        self.assertLessEqual(max(waits), 0.02)
        self.assertEqual(self.curl_timeouts(), ["61", "61", "180"])
        for call in self.calls()[:2]:
            self.assertIn("--socks5-hostname", call["args"])
            self.assertNotIn("-k", call["args"])

    def test_preflight_retry_exhausts_with_exact_wait_schedule(self):
        status, rows, launches, waits = self.run_preflight_engine(
            {"preflight": [{"exit": 28, "code": "000"}]}
        )
        self.assertEqual(status, 1)
        self.assertEqual([phase for phase, _ in launches], ["preflight"] * 3)
        ends = self.select(rows, "attempt_end", "preflight")
        # Backoff starts after completion, independently of the request duration.
        for index, delay in enumerate((15, 30)):
            elapsed = launches[index + 1][1] - launches[index][1] - ends[index]["duration_seconds"]
            self.assertGreaterEqual(elapsed, delay - 0.01)
            self.assertLess(elapsed, delay + 0.2)
        end = self.assert_accounting(rows)
        self.assertEqual(end["counts"]["preflight"], {"issued": 3, "completed": 3})
        self.assertEqual(end["counts"]["target"], {"issued": 0, "completed": 0})
        self.assertEqual(end["verdict_counts"], {"tor": {}, "direct": {}})

    def test_preflight_nonretryable_responses_stop_immediately(self):
        cases = [
            ({"fail": True}, "not_tor", "complete"),
            ({"exit": 60, "code": "000"}, "transport_failure", "complete"),
            ({"exit": 77, "code": "000"}, "local_error", "error"),
            ({"exit": 23, "code": "000"}, "local_error", "error"),
            ({"code": 503}, "http_status", "complete"),
            ({"exit": 28, "code": 200}, "transport_failure", "complete"),
            ({"exit": 99, "code": "000"}, "transport_failure", "complete"),
            ({"body_bytes": 1048576}, "body_limit", "complete"),
        ]
        for body in ('garbage "IsTor":true', '{"IsTor":true', '{"IsTor":"true"}',
                     '{"IsTor":true,"IsTor":false}', '{"IsTor":true,"IP":NaN}', '[]', '{"nested":{"IsTor":true}}'):
            cases.append(({"raw_body": True, "body": body}, "invalid_response", "complete"))
        for response, reason, expected_status in cases:
            with self.subTest(response=response):
                self.clear_logs()
                status, rows, error = self.run_scan("--preflight-retry", "transient", plan={"preflight": [response, {}]})
                self.assertEqual(status, 1, error)
                self.assertEqual(len(self.calls()), 1)
                preflight = self.select(rows, "attempt_end", "preflight")[0]
                self.assertFalse(preflight["tor_verified"])
                self.assertFalse(preflight["preflight_retryable"])
                self.assertEqual(preflight["preflight_reason"], reason)
                self.assertEqual(preflight["status"], expected_status)
                self.assertEqual(self.assert_accounting(rows)["counts"]["target"]["issued"], 0)
                self.assert_clean()

    def test_preflight_timeout_requires_explicit_no_http_response_to_retry(self):
        for response in (
            {"exit": 28, "code": 503, "omit_writeout": True},
            {"exit": 28, "code": "malformed"},
        ):
            with self.subTest(response=response):
                self.clear_logs()
                status, rows, launches, waits = self.run_preflight_engine(
                    {"preflight": [response, {}]}
                )
                self.assertEqual(status, 1)
                self.assertEqual([phase for phase, _ in launches], ["preflight"])
                self.assertEqual(sum(waits), 0)
                preflight = self.select(rows, "attempt_end", "preflight")[0]
                self.assertIs(preflight["complete"], True)
                self.assertEqual(preflight["curl_exit"], 28)
                self.assertIsNone(preflight["http_status"])
                self.assertIs(preflight["preflight_retryable"], False)
                end = self.assert_accounting(rows)
                self.assertEqual(end["counts"]["target"]["issued"], 0)

    def test_preflight_timeout_is_reported_without_target_requests(self):
        for options, timeout in (((), 20), (("--timeout-preflight=3600",), 3600)):
            with self.subTest(timeout=timeout):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    *options,
                    env={"CHECK_TOR_PREFLIGHT_TIMEOUT": "invalid ambient value"},
                    plan={"preflight": [{"exit": 28, "code": "000"}]},
                )
                message = f"Tor startup check timed out after {timeout} seconds."
                self.assertEqual(status, 1)
                self.assertIn(message, error)
                self.assertEqual(self.curl_timeouts(), [str(timeout)])
                self.assertEqual([call["url"] for call in self.calls()], [PREFLIGHT])
                settings = rows[0]["settings"]
                self.assertEqual(settings["timeout_preflight"], timeout)
                self.assertEqual(settings["request_profile"]["preflight_timeout"], timeout)
                end = self.assert_accounting(rows)
                self.assertEqual(end["error"], message)
                self.assertEqual(end["counts"]["target"]["issued"], 0)
                self.assert_clean()

    def test_invalid_preflight_timeout_never_launches_curl(self):
        for options in (
            ("--timeout-preflight", "--"),
            ("--timeout-preflight=",),
            ("--timeout-preflight=0",),
            ("--timeout-preflight=-1",),
            ("--timeout-preflight=1.5",),
            ("--timeout-preflight=3601",),
            ("--timeout-preflight=99999999999999999999",),
        ):
            with self.subTest(options=options):
                status, rows, error = self.run_scan(*options)
                self.assertEqual(status, 2, error)
                self.assertIn("--timeout-preflight", error)
                self.assertEqual(rows, [])
        self.assertEqual(self.calls(), [])
        self.assert_clean()

    def test_preflight_default_and_invalid_policy_never_retry(self):
        status, rows, _ = self.run_scan(plan={"preflight": [{"exit": 35, "code": "000"}, {}]})
        self.assertEqual(status, 1)
        self.assertEqual(len(self.calls()), 1)
        self.assertEqual(rows[0]["planned"]["preflight_requests"], 1)
        self.assertEqual(rows[0]["settings"]["preflight_retry"], "none")
        self.assertEqual(rows[0]["settings"]["preflight_retry_delays"], [])
        self.clear_logs()
        for option in ("unknown", "3", ""):
            status, rows, _ = self.run_scan("--preflight-retry", option)
            self.assertEqual(status, 2)
            self.assertEqual(rows, [])
        for output_format in ("text", "jsonl"):
            result = subprocess.run(
                ["zsh", str(SCANNER), "--format", output_format, "--preflight-retry", "transient", str(self.input)],
                env=self.environment, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_preflight_cancel_during_wait_and_cleanup_failure_stop_admission(self):
        for cancel, cleanup in ((True, False), (False, True)):
            with self.subTest(cancel=cancel, cleanup=cleanup):
                self.clear_logs()
                status, rows, launches, waits = self.run_preflight_engine(
                    {"preflight": [{"exit": 35, "code": "000"}, {}]},
                    cancel_wait=cancel, cleanup_failure=cleanup,
                )
                self.assertEqual(status, 143 if cancel else 1)
                self.assertEqual(len(launches), 1)
                self.assertEqual(self.assert_accounting(rows)["counts"]["target"]["issued"], 0)
                self.assertEqual(rows[-1]["state"], "interrupted" if cancel else "error")
                if cleanup:
                    self.assertEqual(sum(waits), 0)

    def test_default_preflight_cancelled_in_flight_has_unknown_verification(self):
        process = self.spawn(
            plan={"preflight": [{"release_file": str(self.temp / "release-preflight")}]}
        )
        self.wait_for_calls(1, process)
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=5)

        self.assertEqual(process.returncode, 143, stderr)
        self.assertEqual([call["url"] for call in self.calls()], [PREFLIGHT])
        rows = self.parse(stdout)
        preflight = self.select(rows, "attempt_end", "preflight")[0]
        self.assertEqual(preflight["status"], "aborted")
        self.assertIs(preflight["complete"], False)
        self.assertIsNone(preflight["tor_verified"])
        end = self.assert_accounting(rows)
        self.assertEqual(end["state"], "interrupted")
        self.assertEqual(end["counts"]["preflight"], {"issued": 1, "completed": 0})
        self.assertEqual(end["counts"]["target"]["issued"], 0)
        self.assert_no_owned_children()
        self.assert_clean()

    def test_preflight_signal_during_real_retry_wait(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig):
                self.clear_logs()
                process = self.spawn("--preflight-retry", "transient", plan={"preflight": [{"exit": 35, "code": "000"}, {}]})
                prefix = []
                # attempt_end is emitted after the adapter group has been reaped,
                # immediately before the interruptible backoff begins.
                while True:
                    line = process.stdout.readline()
                    self.assertTrue(line, "scanner ended before preflight completion")
                    prefix.append(line)
                    if json.loads(line)["type"] == "attempt_end":
                        break
                process.send_signal(sig)
                stdout, stderr = process.communicate(timeout=5)
                rows = self.parse("".join(prefix) + stdout)
                self.assertEqual(process.returncode, 128 + sig, stderr)
                self.assertEqual(len(self.calls()), 1)
                self.assertEqual(self.assert_accounting(rows)["counts"]["target"]["issued"], 0)
                self.assertEqual(rows[-1]["state"], "interrupted")
                self.assert_no_owned_children()
                self.assert_clean()

    def test_sigint_stops_issuing_reaps_and_reports_missing_pairs(self):
        self.assert_signal_cancellation(signal.SIGINT)

    def test_sigterm_stops_issuing_reaps_and_reports_missing_pairs(self):
        self.assert_signal_cancellation(signal.SIGTERM)

    def assert_signal_cancellation(self, interruption):
        # Separate test instances isolate process ownership and temporary files
        # even when one signal case fails before sending its interruption.
        process = self.spawn(
            "--workers",
            2,
            "--trials",
            3,
            "--control",
            "always",
            "--control-scope",
            "trial",
            targets=[
                "alpha.example.test",
                "beta.example.test",
                "waiting.example.test",
            ],
            env={"MEASUREMENT_TEST_LOG_WRITE_DELAY": "0.01"},
            plan={
                "https://alpha.example.test": [{"delay": 30, "child": True}],
                "https://beta.example.test": [{"delay": 30, "child": True}],
            },
        )
        self.wait_for_calls(3, process, children=2)
        process.send_signal(interruption)
        stdout, stderr = process.communicate(timeout=6)
        self.assertNotEqual(process.returncode, 0, stderr)
        rows = self.parse(stdout)
        end = self.assert_accounting(rows)
        self.assertEqual(end["state"], "interrupted")
        self.assertEqual(len(self.calls()), 3)
        self.assertTrue(
            any(r["state"] == "not_started" for r in end["target_states"])
        )
        pairs = self.select(rows, "pair_end")
        self.assertTrue(pairs)
        self.assertTrue(all(r["state"] == "missing" for r in pairs))
        self.assertTrue(all(r["late"] is None for r in pairs))
        self.assert_no_owned_children()
        self.assert_clean()

    def test_runtime_source_and_request_directory_errors_never_claim_success(self):
        specification = importlib.util.spec_from_file_location(
            "measurement_fault_subject", ROOT / "check_tor_measure.py"
        )
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        for fault in ("source", "request-directory", "launch"):
            with self.subTest(fault=fault):
                records = []

                class CaptureWriter:
                    failed = False

                    def __init__(self, common):
                        self.common = common

                    def emit(self, kind, **fields):
                        records.append(dict(self.common, type=kind, **fields))

                    def restore(self):
                        pass

                with mock.patch.object(coordinator, "Writer", CaptureWriter):
                    args = coordinator.arguments([str(self.input)])
                    engine = coordinator.Engine(
                        args, coordinator.load_targets(self.input)
                    )
                operation = (
                    mock.patch.object(
                        Path,
                        "read_bytes",
                        side_effect=OSError("synthetic source failure"),
                    )
                    if fault == "source"
                    else mock.patch.object(
                        Path,
                        "mkdir",
                        side_effect=OSError("synthetic directory failure"),
                    )
                    if fault == "request-directory"
                    else contextlib.nullcontext()
                )
                with (
                    operation,
                    mock.patch.object(
                        coordinator.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess([], 0, stdout=b"{}"),
                    ),
                    mock.patch.object(
                        coordinator.subprocess,
                        "Popen",
                        side_effect=OSError("synthetic launch failure")
                        if fault == "launch"
                        else None,
                    ) as popen,
                ):
                    self.assertEqual(engine.run(), 1)
                    self.assertEqual(
                        popen.call_count,
                        1 if fault == "launch" else 0,
                        "unexpected observation invocation count",
                    )
                self.assertEqual(records[-1]["type"], "run_end")
                self.assertEqual(records[-1]["state"], "error")
                self.assertIs(records[-1]["complete"], False)
                self.assertEqual(
                    records[-1]["counts"]["target"], {"issued": 0, "completed": 0}
                )
                self.assertFalse(Path(engine.temp.name).exists())
                self.assertEqual(
                    records[-1]["counts"]["preflight"], {"issued": 0, "completed": 0}
                )
                if fault == "launch":
                    starts = self.select(records, "attempt_start")
                    self.assertEqual(len(starts), 1)
                    self.assertIs(starts[0]["adapter_started"], False)
                    self.assertIs(
                        self.select(records, "attempt_end")[0]["complete"], False
                    )

    def test_departing_group_permission_transition_retries_only_owned_group(self):
        specification = importlib.util.spec_from_file_location(
            "measurement_group_fault_subject", ROOT / "check_tor_measure.py"
        )
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        engine = object.__new__(coordinator.Engine)
        leader = mock.Mock()
        leader.poll.return_value = None
        engine.active = {42: {"process": leader}}
        # Reproduce macOS's transient EPERM before waitpid observes departure.
        with mock.patch.object(
            coordinator.os, "killpg", side_effect=[PermissionError(), None]
        ) as send:
            engine.kill_group(42, signal.SIGTERM)
            self.assertEqual(send.call_args_list, [mock.call(42, signal.SIGTERM)] * 2)
        # A denial that persists against a live leader must never be ignored.
        with mock.patch.object(coordinator.os, "killpg", side_effect=PermissionError()):
            with self.assertRaises(PermissionError):
                engine.kill_group(42, signal.SIGTERM)

    def test_output_oserror_stops_before_requests_and_cleans_up(self):
        specification = importlib.util.spec_from_file_location(
            "measurement_output_fault_subject", ROOT / "check_tor_measure.py"
        )
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        args = coordinator.arguments([str(self.input)])
        engine = coordinator.Engine(args, coordinator.load_targets(self.input))
        with (
            mock.patch.object(
                coordinator.os, "write", side_effect=OSError("synthetic output failure")
            ),
            mock.patch.object(
                coordinator.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=b"{}"),
            ),
            mock.patch.object(coordinator.subprocess, "Popen") as popen,
        ):
            self.assertEqual(engine.run(), 1)
            self.assertEqual(
                popen.call_count, 0, "observation subprocess launched before fault"
            )
        self.assertIs(engine.writer.failed, True)
        self.assertFalse(Path(engine.temp.name).exists())

    def test_local_adapter_failure_is_an_error_without_a_native_verdict(self):
        copy = self.temp / "scanner-copy"
        copy.mkdir()
        for filename in (
            "check_tor.zsh",
            "check_tor_core.zsh",
            "check_tor_measure.py",
            "check_tor_probe.zsh",
            "check_tor_retry.py",
            "check_tor_onion.py",
        ):
            shutil.copy2(ROOT / filename, copy / filename)
        (copy / "check_tor_probe.zsh").write_text(
            "#!/usr/bin/env zsh\nprint -r -- '{}'\n"
        )
        status, rows, error = self.run_scan(scanner_path=copy / "check_tor.zsh")
        self.assertNotEqual(status, 0)
        self.assertEqual(self.calls(), [])
        ends = self.select(rows, "attempt_end")
        self.assertEqual(len(ends), 1)
        self.assertEqual(ends[0]["status"], "error")
        self.assertIs(ends[0]["complete"], False)
        for key in ("verdict", "http_status", "curl_exit", "body_limited"):
            self.assertIsNone(ends[0][key])
        self.assertEqual(self.assert_accounting(rows)["state"], "error")
        self.assert_clean()

    def test_default_curl_timeouts(self):
        status, _, error = self.run_scan(
            plan={"https://alpha.example.test|tor": [{"code": 403}]},
        )
        self.assertEqual(status, 0, error)
        self.assertEqual(self.curl_timeouts(), ["20", "180", "180", "180", "20"])

    def test_legacy_controls_and_requested_timeout_metadata(self):
        for control, direct_count in [("always", 1), ("never", 0)]:
            self.clear_logs()
            status, rows, error = self.run_scan(
                "--control",
                control,
                "--timeout-first",
                17,
                "--timeout-retry",
                13,
                "--timeout-clearnet",
                11,
                plan={"https://alpha.example.test|tor": [{"code": 403}, {"code": 200}]},
            )
            self.assertEqual(status, 0, error)
            ends = self.select(rows, "attempt_end", "target")
            self.assertEqual(
                [row["requested_timeout"] for row in ends],
                [17, 13] + ([11] if direct_count else []),
            )
            self.assertEqual(
                sum(row["route"] == "direct" for row in ends), direct_count
            )
            self.assertEqual(
                self.curl_timeouts(),
                ["20", "17", "13"] + (["11"] if direct_count else []),
            )
            start = self.select(rows, "run_start")[0]
            self.assertEqual(start["settings"]["trial_policy"], "failure-retry")
            self.assertRegex(start["scanner"]["source_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(start["planned"]["target_count"], 1)
            self.assertGreaterEqual(
                start["planned"]["target_requests_upper_bound"], len(ends)
            )
            self.assert_accounting(rows)

    def test_empty_curl_metadata_fields_do_not_shift_error_text(self):
        diagnostic = "synthetic diagnostic\twith tab"
        status, rows, error = self.run_scan(
            "--control",
            "never",
            "--circuits",
            1,
            plan={
                "https://alpha.example.test": [
                    {
                        "exit": 28,
                        "code": "000",
                        "tls": "",
                        "final_url": "",
                        "error": diagnostic,
                    }
                ]
            },
        )
        self.assertEqual(status, 0, error)
        target = self.select(rows, "attempt_end", "target")[0]
        self.assertIs(target["complete"], True)
        self.assertEqual(target["verdict"], "TIMEOUT")
        self.assertEqual(target["curl_exit"], 28)
        self.assertIsNone(target["http_status"])
        self.assertIsNone(target["final_url"])
        self.assertEqual(target["redirect_count"], 0)
        self.assertEqual(target["curl_error"], diagnostic)
        self.assertIsNone(target["local_error"])
        self.assert_accounting(rows)
        self.assert_clean()

    def test_curl_write_error_is_local_unless_body_cap_was_reached(self):
        status, rows, error = self.run_scan(
            "--max-body-bytes=512KiB",
            "--trials",
            2,
            "--control",
            "never",
            targets=["alpha.example.test", "must-not-run.example.test"],
            plan={
                "https://alpha.example.test": [
                    {"exit": 23, "error": "Failed writing received data"}
                ]
            },
        )
        self.assertNotEqual(status, 0, error)
        self.assertEqual(
            [call["url"] for call in self.calls()],
            [PREFLIGHT, "https://alpha.example.test"],
        )
        target = self.select(rows, "attempt_end", "target")[0]
        self.assertEqual(target["status"], "error")
        self.assertIs(target["complete"], False)
        self.assertIsNone(target["verdict"])
        self.assertEqual(target["http_status"], 200)
        self.assertEqual(target["curl_exit"], 23)
        self.assertEqual(target["curl_error"], "Failed writing received data")
        self.assertIs(target["body_limited"], False)
        self.assertTrue(target["local_error"])
        self.assertEqual(self.assert_accounting(rows)["state"], "error")
        self.assert_clean()
        self.clear_logs()
        status, rows, error = self.run_scan(
            "--max-body-bytes=512KiB",
            "--control",
            "never",
            targets=["alpha.example.test"],
            plan={
                "https://alpha.example.test": [{"exit": 23, "body_bytes": 512 * 1024}]
            },
        )
        self.assertEqual(status, 0, error)
        target = self.select(rows, "attempt_end", "target")[0]
        self.assertEqual(target["status"], "complete")
        self.assertIs(target["complete"], True)
        self.assertEqual(target["verdict"], "WARN")
        self.assertEqual(target["curl_exit"], 23)
        self.assertIs(target["body_limited"], True)
        self.assertEqual(self.assert_accounting(rows)["state"], "complete")
        self.assert_clean()

    def test_preflight_sink_failure_is_a_setup_error(self):
        executable = shutil.which("head")
        wrapper = self.bin / "head"
        wrapper.write_text(
            "#!"
            + sys.executable
            + "\nimport subprocess,sys\nsubprocess.run(["
            + repr(executable)
            + "] + sys.argv[1:], check=False)\nsys.exit(1)\n"
        )
        wrapper.chmod(0o755)
        status, rows, error = self.run_scan()
        self.assertNotEqual(status, 0, error)
        self.assertEqual([call["url"] for call in self.calls()], [PREFLIGHT])
        preflight = self.select(rows, "attempt_end", "preflight")[0]
        self.assertEqual(preflight["status"], "error")
        self.assertIs(preflight["complete"], False)
        self.assertIsNone(preflight["verdict"])
        self.assertEqual(preflight["http_status"], 200)
        self.assertEqual(preflight["curl_exit"], 0)
        self.assertTrue(preflight["local_error"])
        end = self.assert_accounting(rows)
        self.assertEqual(end["state"], "error")
        self.assertEqual(end["counts"]["target"], {"issued": 0, "completed": 0})
        self.assertEqual(len(self.calls("end")), 1)
        self.assert_no_owned_children()
        self.assert_clean()

    def test_local_processing_failures_preserve_transport_and_stop_run(self):
        for command in ("head", "awk", "wc"):
            with self.subTest(command=command):
                self.clear_logs()
                executable = shutil.which(command)
                wrapper = self.bin / command
                # Complete the real read first, then fail locally. In the head
                # case this lets curl finish successfully and isolates the sink
                # failure from a transport error or a broken response pipe.
                real_command = "[" + repr(executable) + "] + sys.argv[1:]"
                if command == "head":
                    behavior = (
                        "result=subprocess.run("
                        + real_command
                        + ", stdout=subprocess.PIPE, check=False)\n"
                        "sys.stdout.buffer.write(result.stdout)\n"
                        "sys.exit(result.returncode if b'IsTor' in result.stdout else 1)\n"
                    )
                elif command == "wc":
                    behavior = (
                        "body=sys.stdin.buffer.read()\n"
                        "if b'IsTor' in body:\n"
                        "    sys.exit(subprocess.run("
                        + real_command
                        + ", input=body, check=False).returncode)\n"
                        "print('invalid-byte-count')\n"
                    )
                else:
                    behavior = (
                        "subprocess.run("
                        + real_command
                        + ", check=False)\nsys.exit(1)\n"
                    )
                wrapper.write_text(
                    "#!" + sys.executable + "\nimport subprocess,sys\n" + behavior
                )
                wrapper.chmod(0o755)
                try:
                    status, rows, error = self.run_scan(
                        "--trials",
                        2,
                        "--control",
                        "always",
                        targets=["alpha.example.test", "must-not-run.example.test"],
                        plan={
                            "https://alpha.example.test": [
                                {"body": "synthetic response"}
                            ]
                        },
                    )
                finally:
                    wrapper.unlink()
                self.assertNotEqual(status, 0, error)
                self.assertEqual(
                    [call["url"] for call in self.calls()],
                    [PREFLIGHT, "https://alpha.example.test"],
                )
                target = self.select(rows, "attempt_end", "target")
                self.assertEqual(len(target), 1)
                self.assertEqual(target[0]["status"], "error")
                self.assertIs(target[0]["complete"], False)
                self.assertIsNone(target[0]["verdict"])
                self.assertEqual(target[0]["http_status"], 200)
                self.assertEqual(target[0]["curl_exit"], 0)
                self.assertEqual(target[0]["final_url"], "https://alpha.example.test")
                self.assertTrue(target[0]["local_error"])
                if command == "wc":
                    self.assertIsNone(target[0]["body_limited"])
                end = self.assert_accounting(rows)
                self.assertEqual(end["state"], "error")
                self.assertEqual(end["counts"]["target"], {"issued": 1, "completed": 0})
                self.assertEqual(
                    len(self.calls("end")),
                    2,
                    "fake curl must finish before the local processing failure",
                )
                self.assert_no_owned_children()
                self.assert_clean()

    def test_delayed_body_sink_finishes_before_classification(self):
        head = shutil.which("head")
        delayed = self.bin / "head"
        delayed.write_text(
            "#!"
            + sys.executable
            + "\nimport os,sys,time\ntime.sleep(0.1)\nos.execv("
            + repr(head)
            + ", ["
            + repr(head)
            + "] + sys.argv[1:])\n"
        )
        delayed.chmod(0o755)
        status, rows, error = self.run_scan(
            "--control",
            "never",
            "--circuits",
            1,
            plan={
                "https://alpha.example.test": [
                    {"code": 403, "body": "error code: 1020"}
                ]
            },
        )
        self.assertEqual(status, 0, error)
        result = self.select(rows, "attempt_end", "target")[0]
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("Cloudflare 1020", result["detail"])
        self.assert_clean()

    def test_body_limit_remains_inconclusive_and_does_not_retry(self):
        status, rows, error = self.run_scan(
            plan={
                "https://alpha.example.test": [
                    {"code": 403, "body_bytes": 10 * 1024 * 1024}
                ]
            }
        )
        self.assertEqual(status, 0, error)
        self.assertEqual(rows[0]["settings"]["request_profile"]["max_body_bytes"], 10485760)
        ends = self.select(rows, "attempt_end", "target")
        self.assertEqual(len(ends), 1)
        self.assertEqual(ends[0]["verdict"], "WARN")
        self.assertIs(ends[0]["body_limited"], True)
        self.assertEqual(ends[0]["stop_reason"], "body_limit")
        self.assert_clean()

    def test_invalid_body_limits_never_launch_preflight(self):
        for value in ("", "0", "-1", "1.5MiB", "1MB", "10485761", "11MiB", "9" * 25):
            with self.subTest(value=value):
                status, rows, error = self.run_scan("--max-body-bytes=" + value)
                self.assertEqual(status, 2, error)
                self.assertIn("--max-body-bytes", error)
                self.assertEqual(rows, [])
        status, rows, error = self.run_scan("--max-body-bytes", "--")
        self.assertEqual(status, 2, error)
        self.assertIn("expected one argument", error)
        self.assertEqual(rows, [])
        self.assertEqual(self.calls(), [])
        self.assert_clean()

    def test_default_body_limit_reaches_both_routes_and_repeated_trials(self):
        targets = ["alpha.example.test", "beta.example.test"]
        release = self.temp / "body-limit-workers-ready"
        response = {"body_bytes": 2 * 1024 * 1024, "release_file": str(release)}
        process = self.spawn(
            "--workers", 2,
            "--trials", 2,
            "--control", "always",
            "--control-scope", "trial",
            targets=targets,
            plan={"https://" + target: [response] for target in targets},
        )
        try:
            self.wait_for_calls(3, process)  # Both workers reach curl before either is released.
        finally:
            release.touch()
        stdout, error = process.communicate(timeout=20)
        self.assertEqual(process.returncode, 0, error)
        rows = self.parse(stdout)
        self.assertEqual(rows[0]["settings"]["request_profile"]["max_body_bytes"], 10485760)
        attempts = self.select(rows, "attempt_end", "target")
        self.assertEqual(len(attempts), 8)
        for route in ("tor", "direct"):
            self.assertEqual(sum(row["route"] == route for row in attempts), 4)
        for attempt in attempts:
            self.assertEqual(attempt["verdict"], "PASS")
            self.assertIs(attempt["body_limited"], False)
        self.assert_accounting(rows)
        self.assert_clean()

    def test_preflight_uses_a_fixed_body_limit(self):
        status, rows, error = self.run_scan("--max-body-bytes=1")
        self.assertEqual(status, 0, error)
        self.assertEqual(rows[0]["settings"]["request_profile"]["max_body_bytes"], 1)
        preflight = self.select(rows, "attempt_end", "preflight")[0]
        self.assertIs(preflight["tor_verified"], True)
        self.assertIs(preflight["body_limited"], False)
        self.assert_clean()

        self.clear_logs()
        status, rows, error = self.run_scan(
            "--max-body-bytes=10485760",
            plan={"preflight": [{"body_bytes": 1048576}]},
        )
        self.assertNotEqual(status, 0, error)
        self.assertEqual([call["url"] for call in self.calls()], [PREFLIGHT])
        preflight = self.select(rows, "attempt_end", "preflight")[0]
        self.assertIs(preflight["tor_verified"], False)
        self.assertIs(preflight["body_limited"], True)
        self.assertIsNone(preflight["local_error"])
        self.assert_accounting(rows)
        self.assert_clean()

    def test_preflight_parser_independently_bounds_verification_body(self):
        from check_tor_measure import Engine

        verification = b'{"IsTor":true}'
        path = self.temp / "body"
        # Exercise the Python guard independently of the shell's cutoff flag.
        for size, reason in ((1048575, "verified"), (1048576, "invalid_response")):
            with self.subTest(size=size):
                path.write_bytes(verification.ljust(size))
                result = {
                    "body_limited": False,
                    "local_error": None,
                    "curl_exit": 0,
                    "http_status": 200,
                }
                Engine.verify_preflight(result, self.temp, "complete")
                self.assertEqual(result["preflight_reason"], reason)
                self.assertIs(result["tor_verified"], reason == "verified")

    def test_redirect_userinfo_is_never_stored(self):
        status, rows, error = self.run_scan(
            "--control",
            "never",
            plan={
                "https://alpha.example.test": [
                    {
                        "redirects": 1,
                        "final_url": "https://private-user:private-password@redirect.example.test/destination?q=1",
                    }
                ]
            },
        )
        self.assertEqual(status, 0, error)
        serialized = json.dumps(rows) + error
        self.assertNotIn("private-user", serialized)
        self.assertNotIn("private-password", serialized)
        self.assertEqual(
            self.select(rows, "attempt_end", "target")[0]["final_url"],
            "https://redirect.example.test/destination?q=1",
        )
        self.assertEqual(
            self.select(rows, "attempt_end", "target")[0]["redirect_count"], 1
        )

    def test_cancelled_conditional_observation_keeps_missing_pair(self):
        specification = importlib.util.spec_from_file_location(
            "measurement_cancel_subject", ROOT / "check_tor_measure.py"
        )
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        # Exercise both the normal finish path and a result drained in cleanup.
        for during_drain in (False, True):
            with self.subTest(during_drain=during_drain):
                self.clear_logs()
                records = []

                class CaptureWriter:
                    failed = False

                    def __init__(self, common):
                        self.common = common

                    def emit(self, kind, **fields):
                        records.append(dict(self.common, type=kind, **fields))
                        if (
                            not during_drain
                            and kind == "attempt_end"
                            and fields.get("phase") == "target"
                        ):
                            os.kill(os.getpid(), signal.SIGTERM)

                    def restore(self):
                        pass

                original_finish = coordinator.Engine.finish

                def finish(engine, task, abort=False):
                    if during_drain and task["fields"]["phase"] == "target":
                        os.kill(os.getpid(), signal.SIGTERM)
                        abort = True
                    return original_finish(engine, task, abort=abort)

                handlers = {
                    sig: signal.getsignal(sig)
                    for sig in (signal.SIGINT, signal.SIGTERM)
                }
                try:
                    with (
                        mock.patch.dict(
                            os.environ,
                            dict(
                                self.environment,
                                MEASUREMENT_TEST_PLAN=json.dumps(
                                    {"https://alpha.example.test": [{"code": 403}]}
                                ),
                            ),
                        ),
                        mock.patch.object(coordinator, "Writer", CaptureWriter),
                        mock.patch.object(coordinator.Engine, "finish", finish),
                    ):
                        code = coordinator.main(
                            [
                                "--trials",
                                "1",
                                "--control",
                                "conditional",
                                "--control-scope",
                                "trial",
                                str(self.input),
                            ]
                        )
                finally:
                    for sig, handler in handlers.items():
                        signal.signal(sig, handler)
                self.assertEqual(code, 143)
                attempts = self.select(records, "attempt_end", "target")
                self.assertEqual(len(attempts), 1)
                self.assertTrue(attempts[0]["complete"])
                pairs = self.select(records, "pair_end")
                self.assertEqual(len(pairs), 1)
                self.assertEqual(pairs[0]["missing_routes"], ["direct"])
                self.assertEqual(pairs[0]["state"], "missing")
                self.assertEqual(records[-1]["state"], "interrupted")
                self.assertEqual(len(self.calls()), 2)
                self.assert_clean()
                self.assert_no_owned_children()

    def test_cautious_hostname_stops_both_routes_and_normalized_duplicates(self):
        for order, route in (("tor-first", "tor"), ("direct-first", "direct")):
            with self.subTest(order=order):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    "--execution-policy", "paired-cautious", "--trials", 3,
                    "--control", "always", "--control-scope", "trial", "--order", order,
                    targets=["alpha.example.test/a", "ALPHA.example.test.:8443/b", "beta.example.test"],
                    plan={"https://alpha.example.test/a|" + route: [{"code": 429}]},
                )
                self.assertEqual(status, 3, error)
                ends = self.select(rows, "attempt_end", "target")
                self.assertEqual(sum(r["target_id"] == "target-1" for r in ends), 1)
                self.assertFalse(any(r["target_id"] == "target-2" for r in ends))
                self.assertEqual(sum(r["target_id"] == "target-3" for r in ends), 6)
                trigger = next(r for r in ends if r["http_status"] == 429)
                self.assertTrue(trigger["complete"])
                self.assertEqual(trigger["verdict"], "RATELIMIT")
                self.assertEqual(trigger["detail"], "HTTP 429 — too many requests")
                omissions = self.select(rows, "target_omission")
                self.assertEqual(len(omissions), 2)
                self.assertTrue(all(r["triggering_attempt_id"] == trigger["attempt_id"] for r in omissions))
                self.assertEqual([sum(x["count"] for x in r["known_required"]) for r in omissions], [5, 6])
                pair = self.select(rows, "pair_end")[0]
                self.assertEqual(pair["state"], "missing")
                self.assertEqual(pair["aborted_routes"], [])
                self.assertIsNone(pair["observed_start_gap_seconds"])
                self.assertEqual(pair["missing_reason"]["triggering_attempt_id"], trigger["attempt_id"])
                end = rows[-1]
                self.assertEqual(end["state"], "policy_stopped")
                self.assertIs(end["complete"], False)
                self.assertIs(end["schedule_complete"], False)
                self.assertIs(end["policy_truncated"], True)
                self.assertEqual(end["omission_counts"], {"known_required": 11, "eligibility_undetermined": 0})
                self.assertEqual([r["state"] for r in end["target_states"]], ["partial", "not_started", "complete"])
                self.assert_accounting(rows)

    def test_cautious_second_member_429_preserves_pair_and_omits_later_trials(self):
        for order, route in (("tor-first", "direct"), ("direct-first", "tor")):
            with self.subTest(order=order):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    "--execution-policy", "paired-cautious", "--trials", 2,
                    "--control", "always", "--control-scope", "trial", "--order", order,
                    plan={"https://alpha.example.test|" + route: [{"code": 429}]},
                )
                self.assertEqual(status, 3, error)
                self.assertEqual(len(self.select(rows, "attempt_end", "target")), 2)
                pair = self.select(rows, "pair_end")[0]
                self.assertEqual(pair["state"], "complete")
                self.assertEqual(pair["missing_routes"], [])
                self.assertNotIn("missing_reason", pair)
                self.assertEqual(rows[-1]["omission_counts"], {"known_required": 2, "eligibility_undetermined": 0})
                self.assertEqual(rows[-1]["target_states"][0]["state"], "partial")
                self.assert_accounting(rows)

    def test_after_pair_only_finishes_triggering_occurrence(self):
        for order, first, partner in (
            ("tor-first", "tor", "direct"), ("direct-first", "direct", "tor"),
            ("counterbalanced", "direct", "tor"),
        ):
            with self.subTest(order=order):
                self.clear_logs()
                seed = ["--seed", "1"] if order == "counterbalanced" else []
                status, rows, error = self.run_scan(
                    "--execution-policy", "paired-cautious", "--rate-limit-stop=after-pair",
                    "--trials", 3, "--control", "always", "--control-scope", "trial",
                    "--workers", 2, "--start-gap", 0.04, "--order", order, *seed,
                    targets=["alpha.example.test/a", "ALPHA.example.test.:8443/b", "beta.example.test"],
                    plan={
                        "https://alpha.example.test/a|" + first: [
                            {"code": 429, "headers": "Retry-After: 17\r\n", "delay": 0.2}
                        ],
                        "https://alpha.example.test/a|" + partner: [
                            {"code": 429, "headers": "Retry-After: 29\r\n"}
                        ],
                    },
                )
                self.assertEqual(status, 3, error)
                self.assertEqual(rows[0]["settings"]["rate_limit_stop"], "after-pair")
                attempts = self.select(rows, "attempt_end", "target")
                alpha = [row for row in attempts if row["target_id"] == "target-1"]
                self.assertEqual([row["route"] for row in alpha], [first, partner])
                self.assertTrue(all(row["complete"] and row["verdict"] == "RATELIMIT" for row in alpha))
                self.assertEqual([row["retry_after"]["wait_seconds"] for row in alpha], [17, 29])
                self.assertEqual(len(attempts), 8)
                self.assertTrue(all(row["target_id"] == "target-3" for row in attempts if row not in alpha))
                stop, = self.select(rows, "hostname_stop")
                self.assertEqual(stop["triggering_attempt_id"], alpha[0]["attempt_id"])
                self.assertEqual(stop["triggering_pair_id"], alpha[0]["pair_id"])
                self.assertEqual(stop["permitted_partner_route"], partner)
                self.assertEqual(alpha[1]["rate_limit_trigger_attempt_id"], alpha[0]["attempt_id"])
                start, = [row for row in self.select(rows, "attempt_start")
                          if "rate_limit_trigger_attempt_id" in row]
                self.assertEqual(start["attempt_id"], alpha[1]["attempt_id"])
                pair, = [row for row in self.select(rows, "pair_end") if row["pair_id"] == alpha[0]["pair_id"]]
                self.assertEqual(pair["state"], "complete")
                self.assertEqual(pair["attempt_ids"], {row["route"]: row["attempt_id"] for row in alpha})
                self.assertGreaterEqual(pair["observed_start_gap_seconds"], 0.04)
                omissions = {row["target_id"]: row for row in self.select(rows, "target_omission")}
                self.assertEqual(set(omissions), {"target-1", "target-2"})
                for target, first_trial in (("target-1", 2), ("target-2", 1)):
                    self.assertEqual(
                        {x["route"]: x["trial_range"] for x in omissions[target]["known_required"]},
                        {"tor": [first_trial, 3], "direct": [first_trial, 3]},
                    )
                end = self.assert_accounting(rows)
                self.assertEqual(end["state"], "policy_stopped")
                self.assertEqual(end["omission_counts"]["known_required"], 10)
                self.assertEqual(end["schedule_accounting"]["known_required_unresolved"], 0)
                self.assertEqual(len(self.calls()), 9)

    def test_after_pair_final_trial_and_second_route_trigger(self):
        for limited, other, permission in (
            ("tor", 403, "direct"), ("direct", 200, None), ("tor", 503, "direct"), ("tor", None, "direct")
        ):
            with self.subTest(limited=limited, other=other):
                self.clear_logs()
                options = [
                    "--execution-policy", "paired-cautious", "--rate-limit-stop", "after-pair",
                    "--trials", 1, "--control", "always", "--control-scope", "trial",
                ]
                status, rows, error = self.run_scan(
                    *options,
                    plan={"https://alpha.example.test": [
                              {"code": other} if other is not None else {"code": 0, "exit": 28}
                          ],
                          "https://alpha.example.test|" + limited: [{"code": 429}]},
                )
                self.assertEqual(status, 0, error)
                self.assertEqual(self.select(rows, "hostname_stop")[0]["permitted_partner_route"], permission)
                self.assertEqual(self.select(rows, "pair_end")[0]["state"], "complete")
                self.assertEqual(self.select(rows, "target_omission"), [])
                self.assertTrue(self.assert_accounting(rows)["schedule_complete"])
                self.assertEqual(len(self.calls()), 3)

    def test_after_pair_partner_carries_passive_onion_evidence(self):
        host = OnionEvidenceTests.host
        for with_advertisements in (False, True):
            with self.subTest(with_advertisements=with_advertisements):
                self.clear_logs()
                extra = (f"Onion-Location: http://{host}/synthetic-private-path\r\n"
                         f'Alt-Svc: h2="{host}:443"\r\n') if with_advertisements else ""
                status, rows, error = self.run_scan(
                    "--execution-policy", "paired-cautious", "--rate-limit-stop", "after-pair",
                    "--trials", 1, "--control", "always", "--control-scope", "trial",
                    plan={
                        "https://alpha.example.test|tor": [{"code": 429, "headers": "Retry-After: 60\r\n" + extra}],
                        "https://alpha.example.test|direct": [{"code": 429, "headers": "Retry-After: 120\r\n" + extra}],
                    },
                )
                self.assertEqual(status, 0, error)
                ends = self.select(rows, "attempt_end", "target")
                self.assertEqual([r["route"] for r in ends], ["tor", "direct"])
                self.assertEqual([r["verdict"] for r in ends], ["RATELIMIT", "RATELIMIT"])
                self.assertEqual([r["retry_after"]["wait_seconds"] for r in ends], [60, 120])
                self.assertEqual(ends[1]["rate_limit_trigger_attempt_id"], ends[0]["attempt_id"])
                self.assertEqual(self.select(rows, "pair_end")[0]["state"], "complete")
                for record in ends:
                    evidence = record["onion_advertisements"]
                    self.assertEqual(evidence["source"], {"https": True, "onion_hostname": False})
                    state = "available" if with_advertisements else "absent"
                    self.assertEqual(evidence["onion_location"]["state"], state)
                    self.assertEqual(evidence["alt_svc"]["state"], state)
                self.assertNotIn("synthetic-private-path", json.dumps(rows))
                self.assertNotIn("onion_advertisements", self.select(rows, "attempt_end", "preflight")[0])
                self.assertEqual(rows[0]["settings"]["onion_advertisement_bounds"]["evidence_bytes"], 4096)
                calls = self.calls()
                self.assertEqual([r["url"] for r in calls], [PREFLIGHT, "https://alpha.example.test", "https://alpha.example.test"])
                self.assertTrue(all("--alt-svc" not in r["args"] for r in calls))
                self.assert_accounting(rows)

    def test_onion_evidence_capture_loss_keeps_completed_verdict(self):
        status, rows, error = self.run_scan(
            "--trials", 1, "--control", "always", "--control-scope", "trial",
            plan={
                "https://alpha.example.test|tor": [{"headers": "Alt-Svc: incomplete", "code": 200}],
                "https://alpha.example.test|direct": [{"omit_writeout": True}],
            },
        )
        self.assertEqual(status, 0, error)
        tor, direct = self.select(rows, "attempt_end", "target")
        self.assertEqual(tor["verdict"], "PASS")
        self.assertTrue(tor["complete"])
        for attempt, reason in ((tor, "incomplete_final_block"), (direct, "native_status_unavailable")):
            self.assertEqual(attempt["onion_advertisements"]["alt_svc"], {"state": "unavailable", "reason": reason})
        self.assertEqual(len(self.calls()), 3)
        self.assert_accounting(rows)

    def test_after_pair_fatal_before_or_during_permitted_partner(self):
        spec = importlib.util.spec_from_file_location("after_pair_subject", ROOT / "check_tor_measure.py")
        coordinator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(coordinator)
        for fault in ("signal_before", "signal_during", "signal_and_local", "signal_and_setup", "signal_accounting", "signal_target_states", "local_during", "launch", "output", "scratch", "cleanup"):
            with self.subTest(fault=fault):
                self.clear_logs()
                coordinator.CANCELLED = 0
                self.addCleanup(setattr, coordinator, "CANCELLED", 0)
                records = []
                permission_key = "rate_limit_trigger_attempt_id"

                class CaptureWriter:
                    failed = False

                    def __init__(self, common):
                        pass

                    def emit(self, kind, **fields):
                        if fault == "output" and kind == "hostname_stop":
                            self.failed = True
                            raise coordinator.OutputFailure("synthetic output failure")
                        records.append(dict(type=kind, **fields))
                        if fault == "signal_before" and kind == "hostname_stop":
                            coordinator.CANCELLED = signal.SIGTERM

                    def restore(self):
                        pass

                options = [
                    "--execution-policy", "paired-cautious", "--rate-limit-stop", "after-pair",
                    "--trials", "2", "--control", "always", "--control-scope", "trial",
                    str(self.input),
                ]
                with mock.patch.object(coordinator, "Writer", CaptureWriter):
                    engine = coordinator.Engine(coordinator.arguments(options), coordinator.load_targets(self.input))
                plan = {"https://alpha.example.test|tor": [{"code": 429}],
                        "https://alpha.example.test|direct": [{
                            "delay": 10 if fault == "signal_during" else 0,
                            "exit": 23 if fault == "signal_and_local" else 0,
                        }]}
                engine.env.update(self.environment, MEASUREMENT_TEST_PLAN=json.dumps(plan))
                original_popen = subprocess.Popen
                original_result = engine.result
                original_cleanup = engine.cleanup
                original_rmtree = shutil.rmtree
                original_read_ready = engine.read_ready
                original_finish = engine.finish
                original_accounting = engine.schedule_accounting
                original_public_target = coordinator.public_target
                accounting_finished = False

                def public_target(target):
                    value = original_public_target(target)
                    if fault == "signal_target_states" and accounting_finished:
                        coordinator.CANCELLED = signal.SIGTERM
                    return value

                def accounting():
                    nonlocal accounting_finished
                    result = original_accounting()
                    accounting_finished = True
                    if fault == "signal_accounting":
                        coordinator.CANCELLED = signal.SIGTERM
                    return result

                def finish(task, abort=False):
                    if fault in ("signal_and_local", "signal_and_setup") and task["fields"]["route"] == "direct":
                        # The adapter has already produced its local I/O error.
                        # Cancellation just before consumption must preserve it.
                        self.assertEqual(task["process"].returncode, 70 if fault == "signal_and_setup" else 0)
                        self.assertTrue(task["eof"])
                        coordinator.CANCELLED = signal.SIGTERM
                        abort = True
                    return original_finish(task, abort=abort)

                def read_ready(*args):
                    progressed = original_read_ready(*args)
                    if fault == "signal_during" and any(call["route"] == "direct" for call in self.calls()):
                        coordinator.CANCELLED = signal.SIGTERM
                    return progressed

                def rmtree(path, *args, **kwargs):
                    if fault == "scratch" and path == Path(engine.temp.name) / "2":
                        self.assertFalse(kwargs.get("ignore_errors", False))
                        raise OSError("synthetic scratch cleanup failure")
                    return original_rmtree(path, *args, **kwargs)

                def popen(command, **kwargs):
                    if fault == "signal_and_setup" and command[3:4] == ["direct"]:
                        (Path(command[2]) / "body").mkdir()
                    if fault == "launch" and command[1].endswith("check_tor_probe.zsh") and command[3:4] == ["direct"]:
                        raise OSError("synthetic partner launch failure")
                    return original_popen(command, **kwargs)

                def result(task, **kwargs):
                    data = original_result(task, **kwargs)
                    if fault == "local_during" and task["fields"]["route"] == "direct":
                        data.update(local_error="synthetic processing failure", verdict=None)
                    return data

                def cleanup():
                    original_cleanup()
                    if fault == "cleanup":
                        raise OSError("synthetic cleanup failure")

                with mock.patch.object(coordinator.subprocess, "Popen", popen), \
                     mock.patch.object(engine, "result", result), \
                     mock.patch.object(coordinator.shutil, "rmtree", rmtree), \
                     mock.patch.object(engine, "read_ready", read_ready), \
                     mock.patch.object(engine, "finish", finish), \
                     mock.patch.object(engine, "schedule_accounting", accounting), \
                     mock.patch.object(coordinator, "public_target", public_target), \
                     mock.patch.object(engine, "cleanup", cleanup):
                    code = engine.run()
                interrupted = fault in ("signal_before", "signal_during", "signal_accounting", "signal_target_states")
                partner_complete = fault in ("cleanup", "signal_accounting", "signal_target_states")
                self.assertEqual(code, 143 if interrupted else 1)
                if fault == "output":
                    self.assertEqual(self.select(records, "run_end"), [])
                    self.assertEqual(len(self.calls()), 2)
                    self.assert_clean()
                    continue
                end = records[-1]
                self.assertEqual(end["state"], "interrupted" if interrupted else "error")
                self.assertEqual(end["omission_counts"]["known_required"], 2)
                self.assertEqual(end["schedule_accounting"]["known_required_unresolved"], int(not partner_complete))
                pair = self.select(records, "pair_end")[0]
                self.assertEqual(pair["missing_routes"], [] if partner_complete else ["direct"])
                self.assertNotIn("missing_reason", pair)
                self.assertEqual(pair["aborted_routes"], ["direct"] if fault == "signal_during" else [])
                target_ends = self.select(records, "attempt_end", "target")
                if fault in ("signal_before", "scratch"):
                    self.assertEqual(len(target_ends), 1)
                    self.assertNotIn("direct", pair["attempt_ids"])
                else:
                    self.assertEqual(len(target_ends), 2)
                    self.assertEqual(target_ends[-1]["adapter_started"], fault != "launch")
                    self.assertEqual(target_ends[-1]["complete"], partner_complete)
                    if fault in ("signal_and_local", "signal_and_setup"):
                        self.assertEqual(target_ends[-1]["status"], "error")
                        self.assertIsNotNone(end["error"])
                    if fault == "signal_and_local":
                        self.assertEqual(target_ends[-1]["local_error"], "local_curl_setup_or_io_failed")
                    self.assertEqual(target_ends[-1][permission_key], target_ends[0]["attempt_id"])
                if fault != "launch":
                    self.assert_accounting(records)
                self.assert_clean()

    def test_cautious_conditional_and_retry_eligibility_accounting(self):
        for fixed in (True, False):
            with self.subTest(fixed=fixed):
                self.clear_logs()
                options = (["--trials", 3, "--control-scope", "trial"] if fixed else ["--circuits", 3])
                status, rows, error = self.run_scan(
                    "--execution-policy", "paired-cautious", *options,
                    plan={"https://alpha.example.test": [{"code": 429}]},
                )
                self.assertEqual(status, 3, error)
                counts = rows[-1]["omission_counts"]
                self.assertEqual(counts, {"known_required": 3 if fixed else 1, "eligibility_undetermined": 2})
                omission = self.select(rows, "target_omission")[0]
                self.assertEqual(omission["reason"], "hostname_stop")
                if fixed:
                    self.assertEqual(self.select(rows, "pair_end")[0]["missing_routes"], ["direct"])
                self.assertEqual(len(self.select(rows, "attempt_start", "target")), 1)
                self.assert_accounting(rows)

    def test_cautious_final_429_and_non429_preserve_full_coverage(self):
        for code in (429, 503, 403, 200):
            with self.subTest(code=code):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    "--execution-policy", "paired-cautious", "--trials", 1,
                    "--control", "always", "--control-scope", "trial",
                    plan={"https://alpha.example.test|direct": [{"code": code}]},
                )
                self.assertEqual(status, 0, error)
                self.assertEqual(rows[-1]["state"], "complete")
                self.assertTrue(rows[-1]["schedule_complete"])
                self.assertFalse(rows[-1]["policy_truncated"])
                self.assertEqual(len(self.select(rows, "hostname_stop")), int(code == 429))
                self.assertEqual(self.select(rows, "target_omission"), [])
                self.assertEqual(self.select(rows, "pair_end")[0]["state"], "complete")
                self.assert_accounting(rows)
        self.clear_logs()
        status, rows, error = self.run_scan(
            "--trials", 2, "--control", "always", "--control-scope", "trial",
            plan={"https://alpha.example.test": [{"code": 429}]},
        )
        self.assertEqual(status, 0, error)
        self.assertEqual(len(self.select(rows, "attempt_end", "target")), 4)
        self.assertNotIn("policy_truncated", rows[-1])

    def test_cautious_virtual_clock_prioritizes_ready_partners(self):
        specification = importlib.util.spec_from_file_location("measurement_priority_subject", ROOT / "check_tor_measure.py")
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        # All order variants use two concurrent bundles. Drain one completion
        # at a time so the second must be consumed before any new launch.
        for control, order, trials, after_pair in (
            ("always", "tor-first", 1, False), ("always", "direct-first", 1, False),
            ("always", "counterbalanced", 1, True), ("conditional", "tor-first", 2, False),
        ):
            with self.subTest(control=control, order=order, after_pair=after_pair):
                records, launches = [], []
                clock = [0.0]
                self.input.write_text("alpha.example.test\nbeta.example.test\ngamma.example.test\n")
                options = ["--execution-policy", "paired-cautious", "--trials", str(trials),
                           "--control", control, "--control-scope", "trial", "--order", order,
                           "--workers", "2", "--start-gap", "0.25"]
                if order == "counterbalanced":
                    options += ["--seed", "0"]

                if after_pair:
                    options += ["--rate-limit-stop", "after-pair"]

                class CaptureWriter:
                    failed = False
                    def __init__(self, common):
                        pass
                    def emit(self, kind, **fields):
                        records.append(dict(type=kind, **fields))
                    def restore(self):
                        pass

                with mock.patch.object(coordinator, "Writer", CaptureWriter):
                    engine = coordinator.Engine(coordinator.arguments(options + [str(self.input)]), coordinator.load_targets(self.input))

                def launch(bundle):
                    if engine.last_launch is not None and clock[0] - engine.last_launch < 0.25:
                        return False
                    route, trial, pair = bundle.pending
                    self.assertLess(len(engine.active), 2)
                    if bundle.target["hostname"] in engine.hostname_stops:
                        self.assertIsNotNone(engine.permitted_partner(bundle))
                    launches.append((bundle.target["target_id"], route, trial, clock[0]))
                    bundle.issued += 1
                    bundle.active = dict(bundle=bundle, request=bundle.pending, start=clock[0],
                                         due=(1.0 if control == "conditional" or len(launches) == 2 else 1.25)
                                         if len(launches) <= 2 else clock[0] + 0.5)
                    bundle.pending = None
                    engine.active[bundle.target["target_id"]] = bundle.active
                    engine.last_launch = clock[0]
                    return True

                def read_ready(wait=0.02):
                    clock[0] = round(clock[0] + wait, 9)
                    for key, task in list(engine.active.items()):
                        if task["due"] > clock[0]:
                            continue
                        bundle = task["bundle"]
                        route, trial, pair = task["request"]
                        limited = after_pair and key == "target-2" and bundle.issued == 1
                        observation = dict(route=route, trial_id=trial, complete=True, status="complete",
                                           target_id=key, pair_id=pair, http_status=429 if limited else 200,
                                           verdict="FAIL" if key == "target-2" and control == "conditional" else "PASS",
                                           attempt_id="virtual-" + str(len(launches)), _start=task["start"])
                        bundle.history = getattr(bundle, "history", []) + [observation]
                        bundle.completed += 1
                        if pair:
                            bundle.pairs[pair]["attempts"][route] = observation
                        bundle.active = None
                        del engine.active[key]
                        bundle.advance(observation)
                        engine.apply_hostname_stop(bundle, observation)
                        return True
                    return False

                try:
                    with mock.patch.object(engine, "launch", launch), mock.patch.object(engine, "read_ready", read_ready):
                        engine.run_cautious_targets()
                finally:
                    engine.selector.close()
                    engine.temp.cleanup()
                self.assertEqual([x[0] for x in launches[:2]], ["target-1", "target-2"])
                if control == "conditional":
                    # Alpha's next Tor trial is pending unpaired work; beta's
                    # conditional direct partner takes the first freed slot.
                    self.assertEqual(launches[2][:2], ("target-2", "direct"))
                else:
                    # Both ready partners win before gamma is admitted.
                    self.assertEqual([x[0] for x in launches[2:4]], ["target-2", "target-1"])
                    gamma_start = next(i for i, x in enumerate(launches) if x[0] == "target-3")
                    self.assertGreaterEqual(gamma_start, 4)
                self.assertTrue(all(b[3] - a[3] >= 0.25 - 1e-9 for a, b in zip(launches, launches[1:])))
                self.assertTrue(all(r["state"] == "complete" for r in records if r["type"] == "bundle_end"))

    def test_cautious_terminal_precedence_and_independent_coverage(self):
        specification = importlib.util.spec_from_file_location("measurement_terminal_subject", ROOT / "check_tor_measure.py")
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        for fault in ("error_after_stop", "cancel_after_stop", "cleanup", "late_cancel", "terminal_output"):
            with self.subTest(fault=fault):
                self.clear_logs()
                coordinator.CANCELLED = 0
                records = []
                stopped = fault.endswith("after_stop")
                self.input.write_text("alpha.example.test\nALPHA.example.test./duplicate\nbeta.example.test\n" if stopped else "alpha.example.test\n")

                class CaptureWriter:
                    failed = False
                    def __init__(self, common):
                        self.common = common
                    def emit(self, kind, **fields):
                        if fault == "error_after_stop" and kind == "bundle_start" and fields["target_id"] == "target-3":
                            raise coordinator.Failure("synthetic unrelated failure")
                        if fault == "terminal_output" and kind == "run_end":
                            self.failed = True
                            raise coordinator.OutputFailure("synthetic missing terminal")
                        records.append(dict(self.common, type=kind, **fields))
                        if fault == "cancel_after_stop" and kind == "target_omission":
                            coordinator.CANCELLED = signal.SIGTERM
                    def restore(self):
                        pass

                options = ["--execution-policy", "paired-cautious", "--trials", "1",
                           "--control", "always", "--control-scope", "trial", str(self.input)]
                with mock.patch.object(coordinator, "Writer", CaptureWriter):
                    engine = coordinator.Engine(coordinator.arguments(options), coordinator.load_targets(self.input))
                original_cleanup = engine.cleanup

                def cleanup():
                    original_cleanup()
                    if fault == "cleanup":
                        raise OSError("synthetic late cleanup failure")
                    if fault == "late_cancel":
                        coordinator.CANCELLED = signal.SIGTERM

                with mock.patch.dict(os.environ, dict(self.environment, MEASUREMENT_TEST_PLAN=json.dumps(
                    {"https://alpha.example.test": [{"code": 429}]} if stopped else {}
                ))), mock.patch.object(engine, "cleanup", cleanup):
                    engine.env.update(os.environ)
                    code = engine.run()
                if fault == "terminal_output":
                    self.assertEqual(code, 1)
                    self.assertEqual(self.select(records, "run_end"), [])
                    self.assertTrue(all(x["complete"] for x in self.select(records, "attempt_end")))
                    continue
                end = records[-1]
                self.assertEqual(end["state"], "interrupted" if "cancel" in fault else "error")
                self.assertEqual(code, 143 if "cancel" in fault else 1)
                self.assertFalse(end["complete"])
                self.assertEqual(end["policy_truncated"], stopped)
                self.assertEqual(end["schedule_complete"], not stopped)
                if stopped:
                    self.assertEqual(end["omission_counts"]["known_required"], 3)
                    self.assertEqual(end["schedule_accounting"]["known_required_unresolved"], 2)
                    self.assertEqual(end["target_states"][1]["state"], "not_started")
                else:
                    self.assertEqual(end["schedule_accounting"]["known_required_unresolved"], 0)
                self.assert_accounting(records)
                self.assert_clean()
        coordinator.CANCELLED = 0

    def test_cautious_direct_first_failure_keeps_first_tor_requirement(self):
        specification = importlib.util.spec_from_file_location("measurement_retry_subject", ROOT / "check_tor_measure.py")
        coordinator = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(coordinator)
        args = coordinator.arguments([
            "--execution-policy", "paired-cautious", "--circuits", "3",
            "--control", "always", "--order", "direct-first", str(self.input),
        ])
        bundle = coordinator.Bundle(coordinator.load_targets(self.input)[0], args)
        bundle.advance()
        self.assertEqual(bundle.pending[0], "direct")
        # A launched direct request failed or was aborted before the first Tor
        # observation. Its failure cannot erase the unconditional first Tor.
        bundle.last_request, bundle.pending = bundle.pending, None
        engine = object.__new__(coordinator.Engine)
        engine.args = args
        known, unknown = engine.remaining_work(bundle)
        self.assertEqual(sum(x["count"] for x in known), 2)
        self.assertEqual(sum(x["count"] for x in unknown), 2)
        self.assertEqual(known[0]["route"], "tor")
        self.assertEqual(known[0]["trial_range"], [1, 1])
        self.assertEqual(unknown[0]["trial_range"], [2, 3])

    def test_rate_limit_stop_option_validation_and_defaults(self):
        for options in (
            ("--rate-limit-stop", "after-pair"),
            ("--rate-limit-stop", "immediate"),
            ("--execution-policy", "paired-cautious", "--rate-limit-stop", "invalid"),
            ("--execution-policy", "paired-cautious", "--rate-limit-stop", "after-pair"),
            ("--execution-policy", "paired-cautious", "--rate-limit-stop", "after-pair",
             "--trials", 2, "--control", "always"),
            ("--execution-policy", "paired-cautious", "--rate-limit-stop", "after-pair",
             "--trials", 2, "--control-scope", "trial"),
        ):
            with self.subTest(options=options):
                status, rows, _ = self.run_scan(*options, input_path=self.temp / "nonexistent.txt")
                self.assertEqual(status, 2)
                self.assertEqual(rows, [])
                self.assertEqual(self.calls(), [])
        for output in ("text", "jsonl"):
            result = subprocess.run(
                [str(SCANNER), "--format", output, "--rate-limit-stop", "after-pair", str(self.input)],
                env=self.environment, capture_output=True, check=False, timeout=5,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(self.calls(), [])
        for options, value in (
            ([], None),
            (["--execution-policy", "paired-cautious"], "immediate"),
            (["--execution-policy", "paired-cautious", "--rate-limit-stop", "immediate"], "immediate"),
        ):
            with self.subTest(options=options):
                self.clear_logs()
                status, rows, error = self.run_scan(
                    *options, plan={"https://alpha.example.test": [{"code": 429}]},
                )
                self.assertEqual(status, 0 if value is None else 3, error)
                self.assertEqual(rows[0]["settings"]["rate_limit_stop"], value)
                self.assertEqual(len(self.calls()), 5 if value is None else 2)

    def test_cautious_validation_before_input_and_unnecessary_controls(self):
        status, rows, error = self.run_scan(
            "--execution-policy", "invalid", input_path=self.temp / "nonexistent.txt"
        )
        self.assertEqual(status, 2)
        self.assertIn("invalid choice", error)
        self.assertEqual(rows, [])
        self.assertEqual(self.calls(), [])
        status, rows, error = self.run_scan(
            "--execution-policy", "paired-cautious", "--trials", 3,
            "--control", "conditional", "--control-scope", "trial",
        )
        self.assertEqual(status, 0, error)
        self.assertEqual(rows[-1]["schedule_accounting"]["known_unnecessary"], 3)
        self.assertEqual(rows[-1]["schedule_accounting"]["known_required_unresolved"], 0)
        self.assertTrue(rows[-1]["schedule_complete"])
        self.assert_accounting(rows)

    def test_closed_stdout_stops_and_reaps(self):
        process = self.spawn(
            "--workers",
            2,
            "--control",
            "never",
            targets=["alpha.example.test", "beta.example.test"],
            plan={
                "https://alpha.example.test": [{"delay": 0.15}],
                "https://beta.example.test": [{"delay": 30, "child": True}],
            },
        )
        self.wait_for_calls(3, process)
        process.stdout.close()
        process.wait(timeout=6)
        process.stderr.close()
        self.assertNotEqual(process.returncode, 0)
        self.assert_no_owned_children()
        self.assert_clean()

    def test_blocked_stdout_can_be_interrupted(self):
        targets = [f"target-{number}.example.test" for number in range(16)]
        process = self.spawn(
            "--workers", 4, "--trials", 100, "--control", "never", targets=targets
        )
        self.wait_for_calls(5, process)
        # Leave the pipe unread long enough for detailed records to fill it.
        time.sleep(0.15)
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=6)
        self.assertNotEqual(process.returncode, 0, stderr)
        rows = self.parse(stdout)
        if self.select(rows, "run_end"):
            self.assertEqual(
                self.select(rows, "run_end")[-1]["state"],
                "interrupted",
                self.select(rows, "run_end")[-1].get("error"),
            )
        self.assert_no_owned_children()
        self.assert_clean()


class OnionEvidenceTests(unittest.TestCase):
    url = "https://alpha.example.test/"
    host = "a" * 56 + ".onion"
    other_host = "b" * 56 + ".onion"

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="check-tor-onion-tests-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def evidence(self, headers, *, source=None, raw=None, **native):
        from check_tor_onion import onion_advertisement_evidence

        path = self.directory / "headers"
        if headers is None and raw is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(raw if raw is not None else b"HTTP/2 200\r\n" + headers + b"\r\n")
        initial = source or self.url
        result = dict(http_status=200, redirect_count=0, final_url=initial)
        result.update(native)
        return onion_advertisement_evidence(self.directory, initial, result)

    def test_onion_origin_redaction_and_source_context(self):
        for source, https, onion in (
            (self.url, True, False), ("http://alpha.example.test/", False, False),
            ("https://" + self.host.upper() + "./", True, True),
        ):
            with self.subTest(source=source):
                headers = (
                    "oNiOn-LoCaTiOn: HTTP://sentinel-user:sentinel-pass@"
                    + self.host.upper()
                    + ".:00080/sentinel-path?sentinel-query#sentinel-fragment\r\n"
                    + "Set-Cookie: sentinel-cookie\r\n"
                )
                evidence = self.evidence(headers.encode(), source=source)
                self.assertEqual(evidence["source"], {"https": https, "onion_hostname": onion})
                self.assertEqual(evidence["onion_location"], {
                    "state": "available", "origin": "http://" + self.host + ":80",
                    "omitted_components": ["userinfo", "path", "query", "fragment"],
                })
                self.assertEqual(evidence["alt_svc"], {"state": "absent", "reason": "field_absent"})
                self.assertNotIn("sentinel-", json.dumps(evidence))

    def test_duplicate_conflicting_and_invalid_onion_location(self):
        location = ("https://sub." + self.host).encode()
        for second in (location, ("http://" + self.other_host).encode()):
            evidence = self.evidence(b"Onion-Location: " + location + b"\r\nOnion-Location: " + second + b"\r\n")
            self.assertEqual(evidence["onion_location"], {"state": "invalid", "reason": "duplicate_fields"})
        for value in (
            b"", b"//" + self.host.encode(), b"ftp://" + self.host.encode(), b"https://short.onion/",
            location + b":0", location + b":65536", location + b"@example.test",
            location + b"/p%xy", location + b"/p\tq", location + b"/bad#first#second",
            location + b"/\xff",
        ):
            with self.subTest(value=value):
                evidence = self.evidence(b"Onion-Location: " + value + b"\r\n")
                self.assertEqual(evidence["onion_location"], {"state": "invalid", "reason": "invalid_onion_url"})
                self.assertEqual(evidence["alt_svc"]["state"], "absent")

    def test_alt_svc_list_order_deduplication_and_allowlist(self):
        headers = (
            f'aLt-SvC: h3="other.example.test:443", h2="{self.host.upper()}.:00443";'
            f' note="sentinel-quoted, h2=not-an-entry", h2=":8443"\r\n'
            f'Alt-Svc: h2="{self.host}:443", h2="{self.other_host}:8443", '
            f'h%2F="{self.host}:444"\r\n'
        )
        evidence = self.evidence(headers.encode())
        self.assertEqual(evidence["alt_svc"], {"state": "available", "entries": [
            {"protocol": "h2", "authority": self.host + ":443"},
            {"protocol": "h2", "authority": self.other_host + ":8443"},
            {"protocol": "h%2F", "authority": self.host + ":444"},
        ]})
        self.assertNotIn("sentinel-", json.dumps(evidence))
        for raw, reason in ((b"clear", "clear"), (b'h2=":443", h3="[::1]:443"', "no_onion_authority")):
            evidence = self.evidence(b"Alt-Svc: " + raw + b"\r\n")
            self.assertEqual(evidence["alt_svc"], {"state": "absent", "reason": reason})
        for raw in (
            f'clear, h2="{self.host}:443"', 'h2="short.onion:443"',
            f'h2="{self.host}:0"', f'h2="{self.host}:65536"', f'h2="{self.host}:443/path"',
            f'h2="sentinel-user@{self.host}:443"', f'h2={self.host}:443',
            f'h2="{self.host}:443"; note="unterminated', f'%68="{self.host}:443"',
            f'h%2f="{self.host}:443"', f'h2="{self.host}:443", ',
        ):
            with self.subTest(raw=raw):
                evidence = self.evidence(("Alt-Svc: " + raw + "\r\n").encode())
                self.assertEqual(evidence["alt_svc"]["state"], "invalid")
                self.assertNotIn("entries", evidence["alt_svc"])
                self.assertEqual(evidence["onion_location"]["state"], "absent")

    def test_alt_svc_opaque_quoted_parameters_are_discarded(self):
        for parameter in (b"\xff", b"\\\xff", b"synthetic-private\x80"):
            with self.subTest(parameter=parameter):
                header = b'Alt-Svc: h2="' + self.host.encode() + b':443"; note="' + parameter + b'"\r\n'
                evidence = self.evidence(header)
                self.assertEqual(evidence["alt_svc"], {"state": "available", "entries": [
                    {"protocol": "h2", "authority": self.host + ":443"},
                ]})
                self.assertNotIn("synthetic-private", json.dumps(evidence))
                self.assertNotIn("\\u00", json.dumps(evidence))
        for header in (b'Alt-Svc: h\xff=":443"\r\n', b'Alt-Svc: h2="\xff:443"\r\n',
                       b'Alt-Svc: h2=":443"; note=\xff\r\n'):
            self.assertEqual(self.evidence(header)["alt_svc"]["state"], "invalid")

    def test_resolved_intermediate_url_is_bounded(self):
        raw = b"".join(
            b"HTTP/1.1 302 Found\r\nLocation: " + location + b"\r\n\r\n"
            for location in (b"/" + b"a" * 4500 + b"/", b"b" * 4500 + b"/", b"/end")
        )
        raw += b"HTTP/1.1 200 OK\r\nOnion-Location: http://" + self.host.encode() + b"\r\n\r\n"
        evidence = self.evidence(None, raw=raw, redirect_count=3, final_url=self.url + "end")
        self.assertIsNone(evidence["source"])
        self.assertEqual(evidence["onion_location"], {
            "state": "unavailable", "reason": "redirect_chain_unavailable",
        })

    def test_capture_and_field_bounds(self):
        from check_tor_onion import BOUNDS

        for raw, native, expected in (
            (None, {}, ("unavailable", "headers_unavailable")),
            (b"HTTP/2 200\r\nAlt-Svc:", {}, ("unavailable", "incomplete_final_block")),
            (b"HTTP/2 200\r\n\r\n", {"http_status": None}, ("unavailable", "native_status_unavailable")),
            (b"HTTP/2 200\r\n\r\n", {"http_status": 302}, ("invalid", "final_status_mismatch")),
            (b"HTTP/2 200\r\n\r\n", {"final_url": self.url + "wrong"}, ("invalid", "final_url_mismatch")),
            (b"HTTP/2 200\r\n\r\nHTTP/2 200\r\n\r\n", {}, ("unavailable", "response_count_mismatch")),
            (b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 Connection established\r\n\r\n",
             {}, ("unavailable", "terminal_block_unavailable")),
            (b"HTTP/2 200\r\nAlt-Svc: a\r\n folded\r\n\r\n", {}, ("invalid", "ambiguous_header_block")),
            (b"x" * (BOUNDS["header_bytes"] + 1), {}, ("truncated", "header_bytes_limit")),
            (b"HTTP/2 103\r\n\r\n" * BOUNDS["response_blocks"] + b"HTTP/2 200\r\n\r\n",
             {}, ("truncated", "response_blocks_limit")),
            (b"HTTP/2 200\r\n" + b"X: y\r\n" * BOUNDS["header_lines"] + b"\r\n",
             {}, ("truncated", "header_lines_limit")),
        ):
            with self.subTest(expected=expected):
                evidence = self.evidence(None, raw=raw, **native)
                self.assertIsNone(evidence["source"])
                self.assertEqual(evidence["onion_location"], dict(zip(("state", "reason"), expected)))
                self.assertEqual(evidence["alt_svc"], evidence["onion_location"])

        for headers, reason in (
            (b"Alt-Svc: clear\r\n" * (BOUNDS["fields_per_type"] + 1), "fields_per_type_limit"),
            (b"Alt-Svc: " + b"x" * (BOUNDS["value_bytes"] + 1) + b"\r\n", "value_bytes_limit"),
            (b"Alt-Svc: " + b", ".join([b'h2=":443"'] * (BOUNDS["alt_entries"] + 1)) + b"\r\n", "alt_entries_limit"),
            (b"Alt-Svc: " + b"x" * (BOUNDS["protocol_bytes"] + 1) + b'=":443"\r\n', "protocol_bytes_limit"),
        ):
            with self.subTest(reason=reason):
                evidence = self.evidence(headers)
                self.assertEqual(evidence["alt_svc"], {"state": "truncated", "reason": reason})
                self.assertEqual(evidence["onion_location"]["state"], "absent")

        longest_host = ("c" * 63 + ".") * 3 + self.host
        self.assertEqual(len(longest_host), 254)
        longest_host = longest_host[1:]
        protocol = "x" * BOUNDS["protocol_bytes"]
        values = ", ".join(f'{protocol}="{longest_host}:{65535 - n}"' for n in range(BOUNDS["alt_entries"]))
        evidence = self.evidence((f"Alt-Svc: {values}\r\nOnion-Location: https://{longest_host}\r\n").encode())
        self.assertEqual(len(evidence["alt_svc"]["entries"]), BOUNDS["alt_entries"])
        self.assertLessEqual(len(json.dumps(evidence, ensure_ascii=True).encode()), BOUNDS["evidence_bytes"])


if __name__ == "__main__":
    unittest.main()
