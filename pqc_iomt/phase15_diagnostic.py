
"""
Phase 15: Gateway Queue and Reauthentication-Burst Diagnostic

Reviewer concern:
Why can risk-adaptive authentication have lower mean latency
than periodic-matched authentication with four gateway workers?

Measures:
- Maximum reauthentication requests in a 1-second interval
- Mean gateway queue delay
- P95 gateway queue delay
- Maximum gateway queue delay
- Mean reauthentication queue delay
- Mean request latency
- Total full handshakes

Initial authentication is excluded from burst measurements.

Uses the original Phase 12 simulator.
Does not modify existing experimental results.
"""

from __future__ import annotations

import argparse
import csv
import math
import statistics

from collections import Counter
from pathlib import Path

from .phase15 import generate_trace
from .phase12 import evaluate
from .phase6 import load_costs


POLICIES = (
    "periodic_matched",
    "risk_adaptive",
)

SCHEDULES = (
    "fixed",
    "random_start",
    "arrival_jitter",
)


def percentile(values, p):

    if not values:
        return 0.0

    ordered = sorted(values)

    index = math.ceil(p * len(ordered)) - 1
    index = max(0, min(index, len(ordered) - 1))

    return ordered[index]


def analyze_logs(logs, bin_ms=1000.0):

    # All successfully completed authentication requests.
    completed = [
        row for row in logs
        if row["mode"] in ("full", "renew")
    ]

    # Exclude the initial full authentication.
    # Only subsequent full handshakes are counted.
    reauthentication = [
        row for row in completed
        if row["mode"] == "full"
        and int(row["session"]) > 0
    ]

    # Count reauthentication requests per second.
    reauth_bins = Counter()

    for row in reauthentication:

        arrival = float(row["arrival_ms"])

        time_bin = int(arrival // bin_ms)

        reauth_bins[time_bin] += 1

    # Queue delay for all completed requests.
    queue_values = [
        float(row["queue_ms"])
        for row in completed
    ]

    # Queue delay for reauthentication requests only.
    reauth_queue_values = [
        float(row["queue_ms"])
        for row in reauthentication
    ]

    return {

        "peak_reauth_per_1s":
            max(reauth_bins.values(), default=0),

        "mean_queue_ms":
            statistics.mean(queue_values)
            if queue_values else 0.0,

        "p95_queue_ms":
            percentile(queue_values, 0.95),

        "max_queue_ms":
            max(queue_values, default=0.0),

        "mean_reauth_queue_ms":
            statistics.mean(reauth_queue_values)
            if reauth_queue_values else 0.0,
    }


def run(args):

    output = Path(args.output)

    output.mkdir(
        parents=True,
        exist_ok=True,
    )

    costs = load_costs(args.summary_csv)

    records = []

    for schedule in SCHEDULES:

        print(
            f"\nSchedule: {schedule}",
            flush=True,
        )

        for trial in range(args.repeats):

            trace = generate_trace(
                devices=args.devices,
                sessions=args.sessions,
                interval=args.interval,
                seed=2026 + trial,
                attack_rate=args.attack_rate,
                schedule=schedule,
                jitter_seconds=args.jitter,
            )

            for suite in args.suites:

                for policy in POLICIES:

                    result, logs = evaluate(
                        rows=trace,
                        policy=policy,
                        suite=suite,
                        workers=args.workers,
                        costs=costs,
                        sensitivity=args.sensitivity,
                        false_alert_rate=args.false_alert_rate,
                        lifetime=120,
                        max_renewals=8,
                        max_age=60,
                        log_requests=True,
                    )

                    diagnostics = analyze_logs(logs)

                    record = {

                        "schedule": schedule,

                        "trial": trial + 1,

                        "suite": suite,

                        "policy": policy,

                        "workers": args.workers,

                        "full_count":
                            result["full_count"],

                        "mean_latency_ms":
                            result["mean_latency_ms"],

                        **diagnostics,
                    }

                    records.append(record)

            if (trial + 1) % 10 == 0:

                print(
                    f"Completed {trial + 1}/{args.repeats}",
                    flush=True,
                )

    # --------------------------------------------------
    # Save individual trial results
    # --------------------------------------------------

    trials_path = output / "diagnostic_trials.csv"

    with trials_path.open("w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(records[0]),
        )

        writer.writeheader()

        writer.writerows(records)

    # --------------------------------------------------
    # Calculate summary results
    # --------------------------------------------------

    metrics = (
        "full_count",
        "peak_reauth_per_1s",
        "mean_latency_ms",
        "mean_queue_ms",
        "p95_queue_ms",
        "max_queue_ms",
        "mean_reauth_queue_ms",
    )

    summary = []

    for schedule in SCHEDULES:

        for suite in args.suites:

            for policy in POLICIES:

                group = [
                    row for row in records

                    if row["schedule"] == schedule
                    and row["suite"] == suite
                    and row["policy"] == policy
                ]

                item = {

                    "schedule": schedule,

                    "suite": suite,

                    "policy": policy,

                    "workers": args.workers,

                    "trials": len(group),
                }

                for metric in metrics:

                    item[metric] = statistics.mean(
                        float(row[metric])
                        for row in group
                    )

                summary.append(item)

    # --------------------------------------------------
    # Save summary results
    # --------------------------------------------------

    summary_path = output / "diagnostic_summary.csv"

    with summary_path.open("w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(summary[0]),
        )

        writer.writeheader()

        writer.writerows(summary)

    # --------------------------------------------------
    # Display results
    # --------------------------------------------------

    print("\nGATEWAY REAUTHENTICATION DIAGNOSTIC")
    print("-" * 110)

    for row in summary:

        print(
            f"{row['schedule']:15s} "
            f"{row['suite']:6s} "
            f"{row['policy']:17s} "

            f"full={row['full_count']:7.1f} "

            f"peak_reauth="
            f"{row['peak_reauth_per_1s']:6.1f} "

            f"queue="
            f"{row['mean_queue_ms']:8.2f} ms "

            f"reauth_queue="
            f"{row['mean_reauth_queue_ms']:8.2f} ms "

            f"latency="
            f"{row['mean_latency_ms']:8.2f} ms"
        )

    print("\nSaved:")
    print(trials_path)
    print(summary_path)


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Phase 15 gateway reauthentication "
            "and queue-delay diagnostic"
        )
    )

    parser.add_argument(
        "--output",
        default="results/phase15_reauthentication_bursts",
    )

    parser.add_argument(
        "--devices",
        type=int,
        default=500,
    )

    parser.add_argument(
        "--sessions",
        type=int,
        default=20,
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=4,
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=100,
    )

    parser.add_argument(
        "--suites",
        nargs="+",
        choices=["pqc", "hybrid"],
        default=["pqc", "hybrid"],
    )

    parser.add_argument(
        "--jitter",
        type=float,
        default=1.0,
    )

    parser.add_argument(
        "--attack-rate",
        type=float,
        default=0.15,
    )

    parser.add_argument(
        "--sensitivity",
        type=float,
        default=0.80,
    )

    parser.add_argument(
        "--false-alert-rate",
        type=float,
        default=0.02,
    )

    parser.add_argument(
        "--summary-csv",
        default=None,
    )

    args = parser.parse_args()

    if args.repeats < 1:
        parser.error("--repeats must be positive")

    if args.jitter < 0:
        parser.error("--jitter cannot be negative")

    run(args)


if __name__ == "__main__":
    main()
