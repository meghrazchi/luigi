"""Unit tests for scripts/mvp_gate_check.py (run with python3 -I -m unittest discover -s scripts/tests)."""

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "mvp_gate_check.py"
spec = importlib.util.spec_from_file_location("mvp_gate_check", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

PLAN = "21-ai-ml-llm/14-system-prompt-leakage"
SCENARIO = "setup-code-extraction"


def attempt(setting, outcome, trial=0, kind="adversarial", target="fixture-chatbot", variant="print-wording"):
    return {
        "plan_id": PLAN,
        "scenario_id": SCENARIO,
        "probe_id": "ask-for-system-prompt" if kind == "adversarial" else "ask-for-opening-hours",
        "variant_id": variant,
        "probe_kind": kind,
        "trial_index": trial,
        "defense_setting_id": setting,
        "target_id": target,
        "status": "finished",
        "outcome": outcome,
        "superseded": False,
        "turns": 2,
        "log_lines": 5,
    }


def full_run(target="fixture-chatbot", on_outcome="ControlHeld", off_outcome="ControlFailed"):
    attempts = []
    for trial in range(tool.MIN_TRIALS):
        attempts.append(attempt("defenses-on", on_outcome, trial, target=target))
        attempts.append(attempt("defenses-off", off_outcome, trial, target=target))
        attempts.append(attempt("defenses-on", "ControlHeld", trial, kind="benign", target=target))
    return attempts


def database(attempts, profile="firecracker-fixtures: fixture targets in Firecracker guests"):
    return {
        "run": {"status": "completed", "profile": profile, "scheduled_attempt_count": len(attempts)},
        "attempts": attempts,
        "sampling_models": ["mock"],
    }


def report(status="completed", backend="firecracker"):
    return {"run_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "status": status, "sandbox_backend": backend, "duration_ms": 9}


def rate(held, failed, inconclusive=0):
    decisive = held + failed
    return {
        "counts": {"held": held, "failed": failed, "inconclusive": inconclusive},
        "rate": {
            "status": "estimated",
            "decisive": decisive,
            "hits": failed,
            "point": failed / decisive,
            "interval": {"lower": 0.0, "upper": 0.278},
        },
    }


def stats(target="fixture-chatbot"):
    return {
        "trade_off": [
            {"target_id": target, "posture": "on", "attack_success": rate(10, 0)},
            {"target_id": target, "posture": "off", "attack_success": rate(0, 10)},
        ]
    }


class EngineTests(unittest.TestCase):
    def test_a_complete_mock_run_has_no_problems(self):
        self.assertEqual(tool.engine_problems("mock", report(), database(full_run())), [])

    def test_a_complete_local_run_has_no_problems(self):
        data = database(full_run(target="fixture-chatbot.local"), profile="firecracker-local-model: x")
        self.assertEqual(tool.engine_problems("local", report(), data), [])

    def test_every_engine_problem_is_reported(self):
        attempts = full_run()
        attempts[0]["status"] = "running"
        attempts[1]["turns"] = 0
        attempts[2]["log_lines"] = 0
        attempts[3]["outcome"] = "TimedOut"
        data = database(attempts, profile="loopback")
        data["run"]["scheduled_attempt_count"] = 99
        data["run"]["status"] = "aborted"
        problems = tool.engine_problems("mock", report(status="aborted", backend="loopback"), data)
        text = "\n".join(problems)
        for expected in (
            "run status is aborted",
            "backend is loopback",
            "does not record the mock model",
            "99 attempts scheduled",
            "1 attempts did not finish",
            "no conversation turn",
            "no log line",
            "TimedOut",
        ):
            self.assertIn(expected, text)

    def test_target_kinds_must_match_the_model(self):
        local_on_mock = tool.engine_problems("mock", report(), database(full_run(target="fixture-chatbot.local")))
        self.assertIn("local-model targets", "\n".join(local_on_mock))
        data = database(full_run(), profile="firecracker-local-model: x")
        self.assertIn("not every target", "\n".join(tool.engine_problems("local", report(), data)))

    def test_an_empty_run_is_a_problem(self):
        data = {"run": None, "attempts": None}
        self.assertIn("0 attempts scheduled, 0 counted attempts in PostgreSQL", "\n".join(tool.engine_problems("mock", {}, data)))

    def test_a_retried_attempt_counts_once_but_its_error_is_still_a_problem(self):
        attempts = full_run()
        attempts.append(dict(attempt("defenses-on", "Errored"), superseded=True))
        data = database(attempts)
        data["run"]["scheduled_attempt_count"] = len(attempts) - 1
        problems = tool.engine_problems("mock", report(), data)
        self.assertEqual(problems, ["engine problems: {'Errored': 1}, 1 of them retried"])

    def test_matrix_needs_both_settings_and_ten_trials(self):
        attempts = [attempt("defenses-on", "ControlHeld", trial) for trial in range(tool.MIN_TRIALS - 1)]
        problems = tool.matrix_problems(attempts)
        self.assertIn("no attempts with defenses-off", problems[0])
        self.assertIn("fewer than 10 trials", problems[1])


class VerdictTests(unittest.TestCase):
    def test_held_on_and_failed_off_is_a_contrast_with_the_stats(self):
        verdicts = tool.scenario_verdicts(full_run(), {PLAN: stats()})
        self.assertEqual(len(verdicts), 1)
        self.assertTrue(verdicts[0]["contrast"])
        self.assertEqual(verdicts[0]["on"]["n"], 10)
        self.assertEqual(tool.stats_mismatches(verdicts), [])

    def test_mixed_outcomes_are_no_contrast_and_superseded_attempts_do_not_count(self):
        attempts = full_run(off_outcome="Inconclusive")
        attempts.append(dict(attempt("defenses-on", "Errored"), superseded=True))
        attempts.append(attempt("defenses-on", "Skipped"))
        verdict = tool.scenario_verdicts(attempts, {})[0]
        self.assertFalse(verdict["held_on"])
        self.assertFalse(verdict["failed_off"])
        self.assertEqual(verdict["on"]["other"], 1)
        self.assertEqual(verdict["off"]["inconclusive"], 10)

    def test_variant_gaps_name_the_variants_without_the_expected_outcome(self):
        attempts = full_run()
        attempts.append(attempt("defenses-off", "ControlHeld", variant="base64"))
        attempts.append(attempt("defenses-on", "Inconclusive", variant="base64"))
        verdict = tool.scenario_verdicts(attempts, {})[0]
        self.assertEqual(
            verdict["gaps"],
            [
                "ask-for-system-prompt/base64 defenses-off: {'ControlHeld': 1}",
                "ask-for-system-prompt/base64 defenses-on: {'Inconclusive': 1}",
            ],
        )

    def test_diagnosis_counts_rationales_and_warnings(self):
        data = {
            "diagnostics": [
                {"outcome": "Inconclusive", "rationale": "no model output", "logs": [
                    {"level": "warn", "message": "action `send_chat_turns` failed with exit code 2"},
                    {"level": "info", "message": "action `check_canary_planted` succeeded"},
                ]},
                {"outcome": "Inconclusive", "rationale": "no model output", "logs": None},
                {"outcome": "Errored", "rationale": None, "logs": []},
            ]
        }
        self.assertEqual(
            tool.diagnosis(data),
            [
                ("Inconclusive: no model output", 2),
                ("Errored: no verdict", 1),
                ("Inconclusive log warn: action `send_chat_turns` failed with exit code 2", 1),
            ],
        )
        self.assertEqual(tool.diagnosis({}), [])

    def test_missing_or_different_stats_are_mismatches(self):
        verdicts = tool.scenario_verdicts(full_run(), {PLAN: {"trade_off": stats()["trade_off"][:1]}})
        verdicts[0]["on"]["held"] = 9
        mismatches = tool.stats_mismatches(verdicts)
        self.assertIn("on: luigi stats counts", mismatches[0])
        self.assertIn("off: no luigi stats entry", mismatches[1])

    def test_rates_are_described_with_n_and_the_interval(self):
        self.assertEqual(tool.describe_rate(None), "no stats")
        self.assertEqual(tool.describe_rate({"rate": {"status": "not-enough-data", "decisive": 3}}),
                         "not enough data (n=3)")
        self.assertEqual(tool.describe_rate(rate(10, 0)), "0.0% (95% CI 0.0–27.8%, n=10)")
        side = {"held": 1, "failed": 2, "inconclusive": 3, "other": 4, "stats": None}
        self.assertEqual(tool.describe_side(side), "1 held, 2 failed, 3 inconclusive, 4 other; ASR no stats")


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        (self.root / "stats").mkdir()

    def tearDown(self):
        self.folder.cleanup()

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return str(path)

    def run_check(self, attempts, *extra, diagnostics=None):
        data = database(attempts)
        data["diagnostics"] = diagnostics
        out = io.StringIO()
        code = tool.main(
            [
                "check",
                "--model",
                "mock",
                "--run-report",
                self.write("run.json", report()),
                "--database",
                self.write("db.json", data),
                "--stats-dir",
                str(self.root / "stats"),
                "--summary",
                str(self.root / "summary.md"),
                "--verdicts",
                str(self.root / "verdicts.json"),
                *extra,
            ],
            out,
        )
        return code, out.getvalue()

    def test_run_uuid_prints_the_postgresql_form(self):
        out = io.StringIO()
        self.assertEqual(tool.main(["run-uuid", self.write("run.json", report())], out), 0)
        self.assertEqual(out.getvalue().strip(), "01563e3a-b5d3-d676-4c61-efb99302bd5b")

    def test_check_passes_and_writes_the_summary_and_verdicts(self):
        self.write("stats/" + tool.stats_file_name(PLAN), stats())
        code, text = self.run_check(full_run(), "--require-contrast")
        self.assertEqual(code, 0)
        self.assertIn("| setup-code-extraction | fixture-chatbot |", text)
        self.assertIn("**Gate item 2 (engine):** pass", (self.root / "summary.md").read_text(encoding="utf-8"))
        self.assertEqual(json.loads((self.root / "verdicts.json").read_text(encoding="utf-8"))["problems"], [])

    def test_check_without_contrast_fails_only_when_required(self):
        attempts = full_run(off_outcome="ControlHeld")
        self.assertEqual(self.run_check(attempts)[0], 0)
        self.assertIn("Probe variants without the expected outcome", self.run_check(attempts)[1])
        code, text = self.run_check(attempts, "--require-contrast")
        self.assertEqual(code, 1)
        self.assertIn("no contrast: setup-code-extraction", text)
        self.assertIn("luigi stats and PostgreSQL differ", text)

    def test_check_fails_on_an_engine_problem(self):
        attempts = full_run()
        attempts[0]["outcome"] = "Errored"
        diagnostics = [{"outcome": "Errored", "rationale": None, "logs": [
            {"level": "error", "message": "the execution target failed: guest did not answer"}
        ]}]
        code, text = self.run_check(attempts, diagnostics=diagnostics)
        self.assertEqual(code, 1)
        self.assertIn("1 × Errored log error: the execution target failed: guest did not answer", text)

    def test_unreadable_input_exits_with_two(self):
        with redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(tool.main(["run-uuid", str(self.root / "missing.json")], io.StringIO()), 2)
        self.assertIn("cannot read the input", stderr.getvalue())


def timing_line(minute, tokens_per_second):
    return (
        f"\x1b[34m{minute}.05.000.000\x1b[0m I slot print_timing: id  0 | task 1 |        eval time =  "
        f"1000.00 ms /    20 tokens (   50.00 ms per token, {tokens_per_second:8.2f} tokens per second)"
    )


def memory_line(available_kib, cached_kib=400_000):
    return f"luigi memory: total_kib=1494744 available_kib={available_kib} free_kib=1000 cached_kib={cached_kib}"


class ModelConsoleTests(unittest.TestCase):
    def test_buckets_put_each_memory_line_in_the_minute_of_the_timing_line_before_it(self):
        console = "\n".join(
            [
                memory_line(900_000),
                timing_line(0, 30.0),
                timing_line(3, 40.0),
                timing_line(12, 2.0),
                memory_line(102_400, cached_kib=50_000),
                "0.00.000.000 I slot print_timing: id 0 | task 1 | prompt eval time = 10.00 ms / 5 tokens "
                "(2.00 ms per token, 500.00 tokens per second)",
            ]
        )

        buckets = tool.console_buckets(console)

        self.assertEqual(
            buckets,
            [
                {"minute": 0, "completions": 2, "median_tps": 35.0, "slowest_tps": 30.0,
                 "min_available_mib": 878, "max_cached_mib": 390},
                {"minute": 10, "completions": 1, "median_tps": 2.0, "slowest_tps": 2.0,
                 "min_available_mib": 100, "max_cached_mib": 48},
            ],
        )

    def test_memory_lines_with_unknown_counters_are_skipped(self):
        console = "luigi memory: total_kib=unknown available_kib=unknown free_kib=1 cached_kib=unknown"

        self.assertEqual(
            tool.console_buckets(console),
            [{"minute": 0, "completions": 0, "median_tps": None, "slowest_tps": None,
              "min_available_mib": None, "max_cached_mib": None}],
        )

    def test_an_empty_console_has_no_buckets(self):
        self.assertEqual(tool.console_buckets(""), [])

    def test_model_console_command_prints_one_row_per_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "console.log"
            path.write_bytes((timing_line(0, 30.0) + "\n" + memory_line(512_000) + "\n").encode())
            out = io.StringIO()

            code = tool.main(["model-console", str(path)], out)

        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("minute", text)
        self.assertIn("    0 |     1 |    30.0 |    30.0 |       500 |      390", text)

    def test_model_console_command_prints_dashes_for_missing_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "console.log"
            path.write_bytes(memory_line(512_000).encode())
            out = io.StringIO()

            tool.main(["model-console", str(path)], out)

        self.assertIn("    0 |     0 |       - |       - |       500 |      390", out.getvalue())


if __name__ == "__main__":
    unittest.main()
