"""Generated contracts for Cerberus's reports and verification scheduler."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hypothesis import given, settings, strategies as st

from cerberus.verify import engine, results

cases = settings(max_examples=30, derandomize=True, deadline=None)
outcomes = st.sampled_from(["passed", "failed"])
test_name = st.from_regex(r"[A-Za-z][A-Za-z0-9]{0,8}", fullmatch=True)


@cases
@given(statuses=st.dictionaries(test_name, outcomes, min_size=1, max_size=8))
def test_ctest_reports_each_test_independently(statuses):
    lines = []
    for index, (name, status) in enumerate(statuses.items(), 1):
        verdict = "...... Passed" if status == "passed" else "***Failed"
        lines.append(f"{index}/{len(statuses)} Test #{index}: {name} {verdict} 0.01 sec")
    assert results.ctest("\n".join(lines)) == statuses


@cases
@given(statuses=st.lists(outcomes, min_size=1, max_size=8))
def test_xcode_failure_survives_later_pass_at_every_level(statuses):
    log = "\n".join(f"Test Case '-[AppTests.ExampleTests testExample]' {status}" for status in statuses)
    expected = "failed" if "failed" in statuses else "passed"
    assert results.xcode(log) == {
        "AppTests": expected,
        "AppTests/ExampleTests": expected,
        "AppTests/ExampleTests/testExample": expected,
    }


@cases
@given(statuses=st.lists(st.sampled_from(["passed", "failure", "error", "skipped"]), min_size=1, max_size=8))
def test_junit_aggregates_repeated_results_and_ignores_skips(statuses):
    entries = []
    for status in statuses:
        child = "" if status == "passed" else f"<{status}/>"
        entries.append(f'<testcase classname="pkg.Example" name="example(1)">{child}</testcase>')
    with TemporaryDirectory() as directory:
        report = Path(directory) / "TEST-Example.xml"
        report.write_text(f"<testsuite>{''.join(entries)}</testsuite>", encoding="utf-8")
        actual = results.junit_dir([report.parent])
    if all(status == "skipped" for status in statuses):
        assert actual == {}
    else:
        expected = "failed" if {"failure", "error"}.intersection(statuses) else "passed"
        assert actual == {"pkg.Example": expected, "pkg.Example.example": expected}


@cases
@given(statuses=st.dictionaries(test_name, outcomes, max_size=8), requested=st.lists(test_name, unique=True, max_size=8))
def test_match_accounts_for_every_requested_name(statuses, requested):
    found, missing = results.match(requested, statuses)
    assert found == {name: statuses[name] for name in requested if name in statuses}
    assert missing == [name for name in requested if name not in statuses]


@cases
@given(
    strict=st.booleans(),
    required=st.booleans(),
    reason=st.sampled_from(["not installed: runner", "nothing selected: no tests", "dry run"]),
)
def test_strict_mode_only_fails_required_unavailable_gates(strict, required, reason):
    gate = engine.Gate(1, "Example", "Example", skip_reason=reason, required=required)
    (result,) = engine.run([gate], strict=strict)
    expected = engine.FAILED if strict and required and reason == "not installed: runner" else engine.SKIPPED
    assert result.gate is gate
    assert result.outcome.status == expected
    assert result.outcome.detail.endswith(reason)
    assert engine.failed([result]) == (expected == engine.FAILED)


@cases
@given(failed_gate=st.integers(min_value=0, max_value=3), stops_run=st.booleans())
def test_failed_gate_only_stops_later_checks_when_configured(failed_gate, stops_run):
    gates = [engine.Gate(i, f"gate {i}", "Example") for i in range(4)]
    gates[failed_gate].stop_on_fail = stops_run
    gates[failed_gate].check = lambda gate, outcome: engine.Outcome(engine.FAILED)
    run = engine.run(gates)
    expected = [engine.PASSED] * 4
    expected[failed_gate] = engine.FAILED
    if stops_run:
        expected[failed_gate + 1:] = [engine.SKIPPED] * (3 - failed_gate)
    assert [result.gate for result in run] == gates
    assert [result.outcome.status for result in run] == expected
    assert engine.failed(run)


@cases
@given(codes=st.lists(st.integers(min_value=0, max_value=3), min_size=1, max_size=5), dry_run=st.booleans())
def test_commands_run_in_order_and_stop_at_the_first_failure(codes, dry_run):
    steps = [engine.Step(["tool", str(index)]) for index in range(len(codes))]
    gate = engine.Gate(1, "Example", "Example", steps=steps)
    with patch.object(engine, "run_step", side_effect=codes) as execute:
        outcome = engine.run_gate(gate, dry_run=dry_run)
    failure = next((i for i, code in enumerate(codes) if code), None)
    expected_steps = [] if dry_run else steps[:failure + 1] if failure is not None else steps
    assert [call.args[0] for call in execute.call_args_list] == expected_steps
    expected = engine.SKIPPED if dry_run else engine.PASSED if failure is None else engine.FAILED
    assert outcome.status == expected


@cases
@given(
    name=test_name,
    verdict=st.sampled_from(["Not Run", "Timeout", "Exception", "SEGFAULT", "Subprocess aborted"]),
)
def test_ctest_abnormal_terminations_never_pass(name, verdict):
    assert results.ctest(f"1/1 Test #1: {name} ***{verdict} 0.01 sec") == {name: "failed"}
