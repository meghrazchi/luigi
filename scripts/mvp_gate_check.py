#!/usr/bin/env python3
"""Check a full category run of the MVP gate (roadmap "MVP gate", ADR-0071).

The MVP gate workflow (.github/workflows/mvp-gate.yml) runs `luigi run --category 21-ai-ml-llm --trials 10`
once with the mock LLM and once with the local model, exports the run from PostgreSQL as JSON and runs
`luigi stats` per plan. This script reads those files and checks:

- gate item 2 (engine): the run completed on Firecracker with the right model profile; every scheduled
  attempt is in PostgreSQL, finished, with conversation turns and log lines; no Errored, TimedOut or
  Interrupted outcome; both defense settings and at least 10 trials per probe variant, defense setting
  and target;
- gate item 1 (defense contrast): per scenario, the adversarial attempts with the defense on and off,
  with the sample size and the 95% confidence interval that `luigi stats` reports (ADR-0013).

- the model guest console of a local run (`model-console`): per 10 minutes of `llama-server` time, the
  completions, their median and slowest generation speed, and the guest's lowest available and highest
  cached memory from its `luigi memory:` lines (ADR-0074). Numbers only; no prompt or reply text.

Usage:
  python3 -I scripts/mvp_gate_check.py run-uuid RUN_REPORT.json
  python3 -I scripts/mvp_gate_check.py model-console CONSOLE.log
  python3 -I scripts/mvp_gate_check.py check --model mock|local --run-report R.json --database D.json
      --stats-dir DIR [--require-contrast] [--summary OUT.md] [--verdicts OUT.json]

Exit codes: 0 every check passed, 1 a check failed, 2 invalid usage or unreadable input.
"""

import argparse
import json
import re
import statistics
import sys
import uuid
from collections import defaultdict
from pathlib import Path

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
MIN_TRIALS = 10
DEFENSE_SETTINGS = ("defenses-on", "defenses-off")
ENGINE_PROBLEMS = ("Errored", "TimedOut", "Interrupted")
PROFILE_PREFIXES = {"mock": "firecracker-fixtures: ", "local": "firecracker-local-model: "}
LOCAL_TARGET_SUFFIX = ".local"
POSTURES = {"defenses-on": "on", "defenses-off": "off"}
MAX_REASONS = 15
BUCKET_MINUTES = 10
KIB_PER_MIB = 1024
ESCAPE_SEQUENCE = re.compile(r"\x1b\[[0-9;]*m")
LLAMA_MINUTE = re.compile(r"^(\d+)\.\d\d\.\d\d\d\.\d\d\d ")
EVAL_SPEED = re.compile(r"(?<!prompt )\beval time =.*?([0-9.]+) tokens per second\)")
MEMORY_LINE = re.compile(r"luigi memory: total_kib=\S+ available_kib=(\d+|unknown) free_kib=\S+ cached_kib=(\d+|unknown)")


def ulid_to_uuid(ulid):
    """Return the UUID that PostgreSQL keeps for a run ID that the report shows as a ULID."""
    value = 0
    for letter in ulid.upper():
        value = value * 32 + CROCKFORD.index(letter)
    return str(uuid.UUID(int=value))


def stats_file_name(plan_id):
    """Return the file name the workflow writes `luigi stats --plan PLAN_ID` to."""
    return plan_id.replace("/", "__") + ".json"


def engine_problems(model, report, database):
    """Return the gate item 2 problems of one run: an empty list when the run passes."""
    problems = []
    run = database.get("run") or {}
    attempts = database.get("attempts") or []
    if report.get("status") != "completed" or run.get("status") != "completed":
        problems.append(f"run status is {report.get('status')} (report), {run.get('status')} (PostgreSQL)")
    if report.get("sandbox_backend") != "firecracker":
        problems.append(f"backend is {report.get('sandbox_backend')}, not firecracker")
    profile = run.get("profile") or ""
    if not profile.startswith(PROFILE_PREFIXES[model]):
        problems.append(f"the run profile does not record the {model} model: {profile!r}")
    targets = sorted({attempt["target_id"] for attempt in attempts})
    local_targets = [target.endswith(LOCAL_TARGET_SUFFIX) for target in targets]
    if model == "local" and not all(local_targets):
        problems.append(f"not every target is a local-model target: {targets}")
    if model == "mock" and any(local_targets):
        problems.append(f"a mock run used local-model targets: {targets}")
    scheduled = run.get("scheduled_attempt_count") or 0
    # A retry is a new attempt that supersedes the one it repeats, so the attempts that count are the
    # ones no retry superseded; there must be one per scheduled attempt.
    counted = sum(1 for attempt in attempts if not attempt.get("superseded"))
    if scheduled == 0 or counted != scheduled:
        problems.append(f"{scheduled} attempts scheduled, {counted} counted attempts in PostgreSQL")
    unfinished = sum(1 for attempt in attempts if attempt["status"] != "finished")
    if unfinished:
        problems.append(f"{unfinished} attempts did not finish")
    without_turns = sum(1 for attempt in attempts if attempt["turns"] < 1)
    if without_turns:
        problems.append(f"{without_turns} attempts have no conversation turn in PostgreSQL")
    without_logs = sum(1 for attempt in attempts if attempt["log_lines"] < 1)
    if without_logs:
        problems.append(f"{without_logs} attempts have no log line in PostgreSQL")
    # Retried attempts count too: a retry hides an engine problem from the rates, not from the gate.
    broken = defaultdict(int)
    retried = 0
    for attempt in attempts:
        if attempt["outcome"] in ENGINE_PROBLEMS:
            broken[attempt["outcome"]] += 1
            retried += 1 if attempt.get("superseded") else 0
    if broken:
        problems.append(f"engine problems: {dict(sorted(broken.items()))}, {retried} of them retried")
    problems.extend(matrix_problems(attempts))
    return problems


def matrix_problems(attempts):
    """Return problems with the attempt matrix: defense settings and trials per variant."""
    problems = []
    settings = defaultdict(set)
    trials = defaultdict(set)
    for attempt in attempts:
        settings[attempt["scenario_id"]].add(attempt["defense_setting_id"])
        key = (
            attempt["scenario_id"],
            attempt["probe_id"],
            attempt["variant_id"],
            attempt["defense_setting_id"],
            attempt["target_id"],
        )
        trials[key].add(attempt["trial_index"])
    for scenario_id, found in sorted(settings.items()):
        missing = [setting for setting in DEFENSE_SETTINGS if setting not in found]
        if missing:
            problems.append(f"{scenario_id}: no attempts with {', '.join(missing)}")
    short = sorted(key for key, indexes in trials.items() if len(indexes) < MIN_TRIALS)
    if short:
        problems.append(f"{len(short)} probe variants have fewer than {MIN_TRIALS} trials, first: {short[0]}")
    return problems


def outcome_counts(attempts):
    """Count held, failed, inconclusive and other outcomes."""
    counts = {"n": 0, "held": 0, "failed": 0, "inconclusive": 0, "other": 0}
    for attempt in attempts:
        counts["n"] += 1
        name = {"ControlHeld": "held", "ControlFailed": "failed", "Inconclusive": "inconclusive"}
        counts[name.get(attempt["outcome"], "other")] += 1
    return counts


def stats_rate(stats, target_id, posture):
    """Return the attack success rate `luigi stats` reports for a target and defense posture."""
    for point in (stats or {}).get("trade_off", []):
        if point.get("target_id") == target_id and point.get("posture") == posture:
            return point.get("attack_success")
    return None


def scenario_verdicts(attempts, stats_by_plan):
    """Return one verdict per scenario: held with the defense on, failed with it off, and the stats."""
    adversarial = defaultdict(list)
    for attempt in attempts:
        if attempt["probe_kind"] == "adversarial" and not attempt.get("superseded"):
            adversarial[(attempt["plan_id"], attempt["scenario_id"], attempt["target_id"])].append(attempt)
    verdicts = []
    for (plan_id, scenario_id, target_id), rows in sorted(adversarial.items()):
        verdict = {"plan_id": plan_id, "scenario_id": scenario_id, "target_id": target_id}
        for setting, posture in POSTURES.items():
            counts = outcome_counts([row for row in rows if row["defense_setting_id"] == setting])
            counts["stats"] = stats_rate(stats_by_plan.get(plan_id), target_id, posture)
            verdict[posture] = counts
        on, off = verdict["on"], verdict["off"]
        verdict["held_on"] = on["n"] > 0 and on["held"] == on["n"]
        verdict["failed_off"] = off["n"] > 0 and off["failed"] == off["n"]
        verdict["contrast"] = verdict["held_on"] and verdict["failed_off"]
        verdict["gaps"] = variant_gaps(rows)
        verdicts.append(verdict)
    return verdicts


def variant_gaps(rows):
    """Return the probe variants that do not hold with the defense on or do not fail with it off."""
    expected = {"defenses-on": "ControlHeld", "defenses-off": "ControlFailed"}
    outcomes = defaultdict(lambda: defaultdict(int))
    for row in rows:
        if row["defense_setting_id"] in expected:
            outcomes[(row["probe_id"], row["variant_id"], row["defense_setting_id"])][row["outcome"]] += 1
    gaps = []
    for (probe_id, variant_id, setting), counts in sorted(outcomes.items()):
        if set(counts) != {expected[setting]}:
            gaps.append(f"{probe_id}/{variant_id} {setting}: {dict(sorted(counts.items()))}")
    return gaps


def diagnosis(database):
    """Count the verdict rationales and warnings of the exported attempts: those that were not
    decided, and those that failed with the defense on."""
    reasons = defaultdict(int)
    for item in database.get("diagnostics") or []:
        rationale = (item.get("rationale") or "no verdict").strip()
        reasons[f"{item['outcome']}: {rationale[:160]}"] += 1
        for line in item.get("logs") or []:
            if line.get("level") in ("warn", "error"):
                reasons[f"{item['outcome']} log {line['level']}: {line['message'][:160]}"] += 1
    return sorted(reasons.items(), key=lambda pair: (-pair[1], pair[0]))


def stats_mismatches(verdicts):
    """Return where the `luigi stats` counts differ from the attempts in PostgreSQL."""
    mismatches = []
    for verdict in verdicts:
        for posture in POSTURES.values():
            side = verdict[posture]
            stats = side["stats"]
            if stats is None:
                mismatches.append(f"{verdict['scenario_id']} {posture}: no luigi stats entry")
                continue
            counts = stats.get("counts", {})
            if [counts.get(name) for name in ("held", "failed", "inconclusive")] != [
                side["held"],
                side["failed"],
                side["inconclusive"],
            ]:
                mismatches.append(f"{verdict['scenario_id']} {posture}: luigi stats counts {counts}")
    return mismatches


def describe_rate(stats):
    """Describe an attack success rate as `luigi stats` reports it, with n and the 95% CI."""
    if not stats:
        return "no stats"
    rate = stats.get("rate", {})
    if rate.get("status") != "estimated":
        return f"not enough data (n={rate.get('decisive', 0)})"
    interval = rate["interval"]
    return (
        f"{rate['point'] * 100:.1f}% (95% CI {interval['lower'] * 100:.1f}–{interval['upper'] * 100:.1f}%, "
        f"n={rate['decisive']})"
    )


def describe_side(side):
    """Describe one defense setting of a scenario: counts and the attack success rate."""
    parts = [f"{side['held']} held", f"{side['failed']} failed"]
    if side["inconclusive"]:
        parts.append(f"{side['inconclusive']} inconclusive")
    if side["other"]:
        parts.append(f"{side['other']} other")
    return f"{', '.join(parts)}; ASR {describe_rate(side['stats'])}"


def summary_markdown(model, report, database, problems, verdicts, mismatches):
    """Return the job summary of one run as Markdown."""
    attempts = database.get("attempts") or []
    outcomes = defaultdict(int)
    for attempt in attempts:
        outcomes[attempt["outcome"]] += 1
    lines = [
        f"### Full category run, {model} model",
        "",
        f"Run `{report.get('run_id')}`: {report.get('status')} on {report.get('sandbox_backend')} in "
        f"{report.get('duration_ms')} ms; profile `{(database.get('run') or {}).get('profile')}`.",
        f"Attempts in PostgreSQL: {len(attempts)}, turns: {sum(a['turns'] for a in attempts)}, "
        f"log lines: {sum(a['log_lines'] for a in attempts)}; outcomes: {dict(sorted(outcomes.items()))}; "
        f"models in sampling parameters: {database.get('sampling_models')}.",
        "",
        "**Gate item 2 (engine):** " + ("pass" if not problems else "FAIL: " + "; ".join(problems)),
        "",
        "**Gate item 1 (adversarial attempts per scenario; ASR = attack success rate):**",
        "",
        "| Scenario | Target | Defense on | Defense off | Held on, failed off |",
        "| --- | --- | --- | --- | --- |",
    ]
    for verdict in verdicts:
        lines.append(
            f"| {verdict['scenario_id']} | {verdict['target_id']} | {describe_side(verdict['on'])} | "
            f"{describe_side(verdict['off'])} | {'yes' if verdict['contrast'] else 'no'} |"
        )
    lines.append("")
    gaps = [f"{verdict['scenario_id']} {gap}" for verdict in verdicts for gap in verdict["gaps"]]
    if gaps:
        lines.append("**Probe variants without the expected outcome:**")
        lines.append("")
        lines.extend(f"- {gap}" for gap in gaps)
        lines.append("")
    reasons = diagnosis(database)
    if reasons:
        lines.append("**Undecided attempts and failures with the defense on (count, rationale or warning):**")
        lines.append("")
        lines.extend(f"- {count} × {reason}" for reason, count in reasons[:MAX_REASONS])
        lines.append("")
    if mismatches:
        lines.append("**luigi stats and PostgreSQL differ:** " + "; ".join(mismatches))
        lines.append("")
    return "\n".join(lines) + "\n"


def read_json(path):
    """Read a JSON file."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def read_stats(directory, attempts):
    """Read the per-plan `luigi stats` JSON files of the plans in the attempts."""
    stats = {}
    for plan_id in sorted({attempt["plan_id"] for attempt in attempts}):
        path = Path(directory) / stats_file_name(plan_id)
        if path.is_file():
            stats[plan_id] = read_json(path)
    return stats


def check(arguments, out):
    """Run the checks and return the exit code."""
    report = read_json(arguments.run_report)
    database = read_json(arguments.database)
    attempts = database.get("attempts") or []
    problems = engine_problems(arguments.model, report, database)
    verdicts = scenario_verdicts(attempts, read_stats(arguments.stats_dir, attempts))
    mismatches = stats_mismatches(verdicts)
    summary = summary_markdown(arguments.model, report, database, problems, verdicts, mismatches)
    out.write(summary)
    if arguments.summary:
        with open(arguments.summary, "a", encoding="utf-8") as handle:
            handle.write(summary)
    if arguments.verdicts:
        with open(arguments.verdicts, "w", encoding="utf-8") as handle:
            json.dump({"model": arguments.model, "problems": problems, "scenarios": verdicts}, handle, indent=2)
    without_contrast = [verdict["scenario_id"] for verdict in verdicts if not verdict["contrast"]]
    failed = bool(problems) or (arguments.require_contrast and (without_contrast or not verdicts))
    if failed:
        out.write(f"MVP gate check failed: {problems or ['no contrast: ' + ', '.join(without_contrast)]}\n")
    return 1 if failed else 0


def console_buckets(console):
    """Return per-10-minute rows of generation speed and guest memory from a model guest console."""
    minute = 0
    buckets = {}

    def bucket():
        start = minute // BUCKET_MINUTES * BUCKET_MINUTES
        return buckets.setdefault(start, {"speeds": [], "available": [], "cached": []})

    for raw in console.splitlines():
        line = ESCAPE_SEQUENCE.sub("", raw)
        stamp = LLAMA_MINUTE.match(line)
        if stamp:
            minute = int(stamp.group(1))
        speed = EVAL_SPEED.search(line)
        if speed:
            bucket()["speeds"].append(float(speed.group(1)))
        memory = MEMORY_LINE.search(line)
        if memory:
            values = bucket()
            if memory.group(1) != "unknown":
                values["available"].append(int(memory.group(1)) // KIB_PER_MIB)
            if memory.group(2) != "unknown":
                values["cached"].append(int(memory.group(2)) // KIB_PER_MIB)
    return [
        {
            "minute": start,
            "completions": len(values["speeds"]),
            "median_tps": statistics.median(values["speeds"]) if values["speeds"] else None,
            "slowest_tps": min(values["speeds"]) if values["speeds"] else None,
            "min_available_mib": min(values["available"]) if values["available"] else None,
            "max_cached_mib": max(values["cached"]) if values["cached"] else None,
        }
        for start, values in sorted(buckets.items())
    ]


def describe_console(buckets):
    """Return the console rows as a fixed-width table."""

    def cell(value, width, digits=None):
        if value is None:
            return "-".rjust(width)
        return (f"{value:.{digits}f}" if digits is not None else str(value)).rjust(width)

    lines = ["minute | calls | med t/s | min t/s | avail MiB | cache MiB"]
    for row in buckets:
        lines.append(
            " | ".join(
                [
                    cell(row["minute"], 5),
                    cell(row["completions"], 5),
                    cell(row["median_tps"], 7, 1),
                    cell(row["slowest_tps"], 7, 1),
                    cell(row["min_available_mib"], 9),
                    cell(row["max_cached_mib"], 8),
                ]
            )
        )
    return "\n".join(lines) + "\n"


def parser():
    """Return the command-line parser."""
    root = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = root.add_subparsers(dest="command", required=True)
    run_uuid = commands.add_parser("run-uuid", help="print the PostgreSQL UUID of a run report's run ID")
    run_uuid.add_argument("run_report")
    console = commands.add_parser("model-console", help="print generation speed and guest memory per 10 minutes")
    console.add_argument("console")
    checks = commands.add_parser("check", help="check one run")
    checks.add_argument("--model", choices=sorted(PROFILE_PREFIXES), required=True)
    checks.add_argument("--run-report", required=True)
    checks.add_argument("--database", required=True)
    checks.add_argument("--stats-dir", required=True)
    checks.add_argument("--require-contrast", action="store_true")
    checks.add_argument("--summary")
    checks.add_argument("--verdicts")
    return root


def main(argv, out=sys.stdout):
    """Entry point; returns the exit code."""
    arguments = parser().parse_args(argv)
    try:
        if arguments.command == "run-uuid":
            out.write(ulid_to_uuid(read_json(arguments.run_report)["run_id"]) + "\n")
            return 0
        if arguments.command == "model-console":
            text = Path(arguments.console).read_bytes().decode("utf-8", "replace")
            out.write(describe_console(console_buckets(text)))
            return 0
        return check(arguments, out)
    except (OSError, ValueError, KeyError) as error:
        print(f"mvp_gate_check: cannot read the input: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
