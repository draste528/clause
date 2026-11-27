#!/usr/bin/env python3
"""Exercise the Linux/macOS release binaries and independently check their evidence."""

import concurrent.futures
import json
from datetime import datetime, timezone
from pathlib import Path
import resource
import select
import signal
import stat
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CLAUSE = ROOT / "dist/clause"
PROBE = ROOT / "dist/probe"
FIXTURES = ROOT / "tests/fixtures"
TIMELINE = FIXTURES / "timeline.json"
CONFIG = FIXTURES / "retry-policy.json"


def run(binary, *args, code=0, **options):
    result = subprocess.run(
        [binary, *args], capture_output=True, text=True, timeout=12, **options
    )
    assert result.returncode == code, (result.args, result.returncode, result.stderr)
    return result


def lines(raw):
    return [json.loads(row) for row in raw.splitlines()]


def simulate_args(state, scenario=TIMELINE):
    return ("simulate", "--config", CONFIG, "--scenario", scenario, "--state-dir", state)


def check_cli(base):
    assert "Policy is valid" in run(
        CLAUSE, "config", "validate", "--file", ROOT / "config/clause.example.json"
    ).stdout
    invalid = run(
        CLAUSE, "config", "validate", "--file", FIXTURES / "invalid-policy.json", code=3
    )
    assert "duplicate field" in invalid.stderr and not invalid.stdout
    assert "--file" in run(CLAUSE, "config", "validate", code=2).stderr
    assert "unarmed" in run(CLAUSE, "status").stdout
    assert json.loads(run(CLAUSE, "status", "--json").stdout)["enforcement"] == "unarmed"

    bad_timeline = base / "bad-timeline.json"
    bad_timeline.write_text(TIMELINE.read_text().replace('"at_ms":5008', '"at_ms":-1', 1))
    never_created = base / "never-created"
    invalid_timeline = run(CLAUSE, *simulate_args(never_created, bad_timeline), code=3)
    assert "invalid kind, fields, or elapsed time" in invalid_timeline.stderr
    assert not invalid_timeline.stdout and not never_created.exists()

    state = base / "state"
    output = run(CLAUSE, *simulate_args(state))
    log = state / "decisions.ndjson"
    raw = log.read_text()
    assert raw == output.stdout == run(CLAUSE, "logs", "--state-dir", state).stdout
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert not (state / "blocked-flows.ndjson").exists()

    records = lines(raw)
    assert records[0]["event"] == "run_started"
    assert records[-1]["event"] == "run_finished"
    assert len(records) == len(json.loads(TIMELINE.read_text())["events"]) + 2
    assert len({record["run_id"] for record in records}) == 1
    assert all(record["mode"] == "simulation" and record["backend"] == "none" for record in records)
    assert all(record["schema_version"] == 1 and record["component"] == "policy" for record in records)
    assert [record["sequence"] for record in records] == list(range(1, len(records) + 1))
    times = [datetime.fromisoformat(record["timestamp"]) for record in records]
    assert times == sorted(times) and all(value.tzinfo == timezone.utc for value in times)
    assert all(value not in raw for value in (
        "example.clause", "EXAMPLETEAM", "example-primary", "probe.example.invalid", "192.0.2."
    ))
    decisions = [record for record in records if record["event"] == "evaluate"]
    expected = [
        ("deny", "evidence_pending"),
        ("allow", "unmanaged_application"),
        ("undetermined", "identity_unknown"),
        ("deny", "vpn_profile_unapproved"),
        ("deny", "ip_not_allowlisted"),
        ("deny", "time_zone_mismatch"),
        ("allow", "all_conditions_met"),
        ("deny", "ipv6_blocked"),
        ("deny", "expired_evidence"),
        ("allow", "all_conditions_met"),
        ("allow", "all_conditions_met"),
        ("deny", "evidence_pending"),
        ("deny", "evidence_pending"),
        ("deny", "invalid_replacement"),
        ("allow", "managed_list_empty"),
    ]
    assert [(row["verdict"], row["reason"]) for row in decisions] == expected
    assert decisions[6]["managed_app_index"] == 0
    assert decisions[8]["ipv4"][1]["evidence_age_ms"] == 5000
    assert decisions[10]["generation"] == 2
    rejected = decisions[-2]
    assert rejected["policy_revision"] == 1 and rejected["managed_apps"] == 1
    assert decisions[-1]["policy_revision"] == 2 and decisions[-1]["managed_apps"] == 0
    attempts = [record["attempt"] for record in records if record["reason"] == "retry_started"]
    assert [(a["id"], a["profile_index"], a["number"]) for a in attempts] == [
        (1, 0, 1), (2, 0, 2), (3, 1, 1), (4, 1, 2), (5, 0, 1)
    ]
    expected_warnings = [record for record in records if record["severity"] == "warn"]
    assert {"retry_exhausted", "obsolete_evidence", "invalid_replacement"} <= {
        record["reason"] for record in expected_warnings
    }
    filtered = run(CLAUSE, "logs", "--state-dir", state, "--level", "warn")
    assert lines(filtered.stdout) == expected_warnings
    assert run(CLAUSE, "logs", "--state-dir", state, "--level", "debug", code=2).stderr
    status = json.loads(run(CLAUSE, "status", "--json", "--state-dir", state).stdout)
    assert status["enforcement"] == "unarmed" and status["backend"] == "none"
    last = status["last_simulation"]
    assert last["run_id"] == records[-1]["run_id"] and last["policy_revision"] == 2
    assert last["ipv4"][0]["state"] == "disabled"
    assert "policy revision 2" in run(CLAUSE, "status", "--state-dir", state).stdout
    return state, decisions


def check_follow_and_concurrency(base):
    state = base / "concurrent"
    state.mkdir(mode=0o700)
    with tempfile.TemporaryFile(mode="w+") as transcript:
        follower = subprocess.Popen(
            [CLAUSE, "logs", "--state-dir", state, "--follow"],
            stdout=transcript, stderr=subprocess.PIPE, text=True,
        )
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
                results = list(executor.map(
                    lambda _: lines(run(CLAUSE, *simulate_args(state)).stdout), range(3)
                ))
            expected = {rows[0]["run_id"]: rows for rows in results}
            assert len(expected) == 3
            raw = run(CLAUSE, "logs", "--state-dir", state).stdout
            records = lines(raw)
            for index in range(0, len(records), len(results[0])):
                group = records[index:index + len(results[0])]
                assert group == expected.pop(group[0]["run_id"])
            assert not expected
            # Wait for the follower to observe all bytes before interrupting it.
            for _ in range(30):
                if transcript.seek(0, 2) == len(raw.encode()):
                    break
                time.sleep(0.1)
            transcript.seek(0)
            assert transcript.read() == raw
        finally:
            if follower.poll() is None:
                follower.send_signal(signal.SIGINT)
            _, error = follower.communicate(timeout=6)
        assert follower.returncode == 0 and not error, error


def check_state_failures(base, state):
    sentinel = base / "sentinel"
    sentinel.write_text("outside")
    bad_state = base / "linked-state"
    bad_state.symlink_to(state, target_is_directory=True)
    assert "real directory" in run(CLAUSE, *simulate_args(bad_state), code=4).stderr
    assert run(CLAUSE, *simulate_args(bad_state / "child"), code=4).stderr
    bad_log_dir = base / "linked-log"
    bad_log_dir.mkdir(mode=0o700)
    (bad_log_dir / "decisions.ndjson").symlink_to(sentinel)
    write_failure = run(CLAUSE, *simulate_args(bad_log_dir), code=4)
    assert "owner-only regular file" in write_failure.stderr
    assert lines(write_failure.stdout)[-1]["event"] == "run_finished"
    assert sentinel.read_text() == "outside"

    malformed = state / "decisions.ndjson"
    with malformed.open("a") as handle:
        handle.write("{malformed}\n")
    failure = run(CLAUSE, "logs", "--state-dir", state, code=4)
    assert "malformed decision record" in failure.stderr

    limited_state = base / "limited"
    def limit_file_size():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))

    full = run(CLAUSE, *simulate_args(limited_state), code=4,
               preexec_fn=limit_file_size, restore_signals=False)
    assert "append decision log" in full.stderr and "file too large" in full.stderr
    assert lines(full.stdout)[-1]["event"] == "run_finished"
    partial = lines(run(CLAUSE, "logs", "--state-dir", limited_state).stdout)
    assert len(partial) == 1 and partial[0]["event"] == "run_started"
    status = json.loads(run(CLAUSE, "status", "--json", "--state-dir", limited_state).stdout)
    assert "last_simulation" not in status
    # A retry in the same directory can append a complete, separately identifiable run.
    complete = lines(run(CLAUSE, *simulate_args(limited_state)).stdout)
    assert complete[-1]["event"] == "run_finished"


def check_loopback(decisions):
    def receive(marker, timeout):
        return subprocess.Popen(
            [PROBE, "receive", "--addr", "127.0.0.1:0", "--marker", marker, "--timeout", timeout],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

    def ready(receiver):
        assert select.select([receiver.stdout], [], [], 3)[0], "receiver readiness timed out"
        line = receiver.stdout.readline().strip().split()
        assert len(line) == 2 and line[0] == "READY", (line, receiver.poll())
        return line[1]

    run(PROBE, "send", "--addr", "192.0.2.10:80", "--marker", "UNREACHABLE", code=2)
    for decision, expected_marker in ((decisions[0], "CLOSED_MARKER"), (decisions[6], "OPEN_MARKER")):
        with receive(expected_marker, "1s" if decision["verdict"] == "deny" else "5s") as receiver:
            addr = ready(receiver)
            if decision["verdict"] == "allow":
                sent = run(PROBE, "send", "--addr", addr, "--marker", expected_marker)
                assert sent.stdout.strip() == f"RECEIPT {expected_marker}"
            out, err = receiver.communicate(timeout=6)
            if decision["verdict"] == "allow":
                assert receiver.returncode == 0 and out.strip() == f"RECEIVED {expected_marker}"
            else:
                assert receiver.returncode == 1 and "timeout" in err and not out

    with receive("EXPECTED", "3s") as receiver:
        addr = ready(receiver)
        run(PROBE, "send", "--addr", addr, "--marker", "WRONG", code=1)
        out, err = receiver.communicate(timeout=4)
        assert not out and receiver.returncode == 1 and "unexpected marker" in err


def main():
    scratch = ROOT / ".clause-local"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="acceptance-", dir=scratch) as temp:
        base = Path(temp)
        state, decisions = check_cli(base)
        print("PASS: release CLI, simulated timeline, status, and independent NDJSON checks")
        check_follow_and_concurrency(base)
        print("PASS: concurrent simulation runs and log follow")
        check_state_failures(base, state)
        print("PASS: invalid paths, malformed log, and controlled write failure")
        check_loopback(decisions)
        print("PASS: actual loopback receipts and absence of a receipt when the harness withholds the sender")


if __name__ == "__main__":
    main()
