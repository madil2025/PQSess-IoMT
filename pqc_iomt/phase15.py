
"""
Phase 15: Gateway Scheduling and Latency Verification

Compare:
1. Fixed request arrivals (original Phase 12)
2. Randomized device start offsets
3. Randomized start offsets with request jitter

Uses the existing Phase 12 causal gateway simulator.
All authentication policies receive identical paired traces.

No existing experimental results are modified.
"""

from __future__ import annotations

import argparse
import csv
import random
import statistics

from pathlib import Path

from .phase10 import make_trace, trace_hash
from .phase12 import evaluate
from .phase6 import load_costs


POLICIES = ("periodic_matched", "risk_adaptive")

SCHEDULES = (
    "fixed",
    "random_start",
    "arrival_jitter",
)


def generate_trace(
    devices,
    sessions,
    interval,
    seed,
    attack_rate,
    schedule,
    jitter_seconds=1.0,
):
    """Generate paired traces with different arrival schedules."""

    rows = make_trace(
        devices,
        sessions,
        interval,
        seed,
        attack_rate,
    )

    if schedule == "fixed":
        return rows

    rng = random.Random(seed + 100000)
    interval_ms = 1000.0 * interval
    jitter_ms = 1000.0 * jitter_seconds

    # Each device receives one random starting offset.
    offsets = {
        d: rng.uniform(0.0, interval_ms)
        for d in range(devices)
    }

    updated = []

    for row in rows:
        item = dict(row)

        d = int(item["device"])
        j = int(item["session"])

        arrival = j * interval_ms + offsets[d]

        if schedule == "arrival_jitter":
            arrival += rng.uniform(
                -jitter_ms,
                jitter_ms,
            )

        item["arrival_ms"] = round(
            max(0.0, arrival),
            6,
        )

        updated.append(item)

    # Check that requests remain ordered for each device.
    by_device = {}

    for row in updated:
        d = int(row["device"])
        by_device.setdefault(d, []).append(row)

    for device_rows in by_device.values():
        device_rows.sort(key=lambda r: int(r["session"]))

        previous = -1.0

        for row in device_rows:
            current = float(row["arrival_ms"])

            if current <= previous:
                current = previous + 0.001
                row["arrival_ms"] = round(current, 6)

            previous = current

    updated.sort(
        key=lambda r: (
            float(r["arrival_ms"]),
            int(r["device"]),
            int(r["session"]),
        )
    )

    return updated


def bootstrap_ci(values, iterations=2000, seed=2026):
    """Return 95% percentile-bootstrap confidence intervals."""

    if not values:
        return None, None

    rng = random.Random(seed)
    n = len(values)

    estimates = []

    for _ in range(iterations):
        sample = [
            values[rng.randrange(n)]
            for _ in range(n)
        ]

        estimates.append(statistics.mean(sample))

    estimates.sort()

    low = estimates[int(0.025 * (iterations - 1))]
    high = estimates[int(0.975 * (iterations - 1))]

    return low, high


def run_experiment(args):

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)

    costs = load_costs(args.summary_csv)

    trials = []

    for schedule in SCHEDULES:

        print(f"\nSchedule: {schedule}", flush=True)

        for trial in range(args.repeats):

            seed = args.seed + trial

            trace = generate_trace(
                args.devices,
                args.sessions,
                args.interval,
                seed,
                args.attack_rate,
                schedule,
                args.jitter,
            )

            current_hash = trace_hash(trace)

            for workers in args.workers:

                results = {}

                for policy in POLICIES:

                    result, _ = evaluate(
                        trace,
                        policy,
                        args.suite,
                        workers,
                        costs,
                        sensitivity=args.sensitivity,
                        false_alert_rate=args.false_alert_rate,
                        lifetime=args.lifetime,
                        max_renewals=args.max_renewals,
                        max_age=args.max_age,
                    )

                    results[policy] = result

                periodic = results["periodic_matched"]
                adaptive = results["risk_adaptive"]

                assert (
                    periodic["trace_hash"]
                    == adaptive["trace_hash"]
                    == current_hash
                )

                record = {
                    "schedule": schedule,
                    "trial": trial + 1,
                    "devices": args.devices,
                    "workers": workers,
                    "suite": args.suite,
                    "trace_hash": current_hash,

                    "periodic_latency_ms":
                        periodic["mean_latency_ms"],

                    "adaptive_latency_ms":
                        adaptive["mean_latency_ms"],

                    "latency_difference_ms":
                        adaptive["mean_latency_ms"]
                        - periodic["mean_latency_ms"],

                    "periodic_queue_ms":
                        periodic["mean_queue_ms"],

                    "adaptive_queue_ms":
                        adaptive["mean_queue_ms"],

                    "queue_difference_ms":
                        adaptive["mean_queue_ms"]
                        - periodic["mean_queue_ms"],

                    "periodic_full":
                        periodic["full_count"],

                    "adaptive_full":
                        adaptive["full_count"],

                    "full_difference":
                        adaptive["full_count"]
                        - periodic["full_count"],

                    "periodic_utilization":
                        periodic["worker_cpu_utilization"],

                    "adaptive_utilization":
                        adaptive["worker_cpu_utilization"],

                    "periodic_completed":
                        periodic["completed"],

                    "adaptive_completed":
                        adaptive["completed"],

                    "periodic_rejected":
                        periodic["reject_count"],

                    "adaptive_rejected":
                        adaptive["reject_count"],
                }

                trials.append(record)

            if (trial + 1) % 10 == 0:
                print(
                    f"Completed {trial + 1}/{args.repeats} trials",
                    flush=True,
                )

    trials_file = output / "trials.csv"

    with trials_file.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(trials[0]),
        )
        writer.writeheader()
        writer.writerows(trials)

    summary = []

    metrics = (
        "latency_difference_ms",
        "queue_difference_ms",
        "full_difference",
    )

    for schedule in SCHEDULES:

        for workers in args.workers:

            group = [
                row for row in trials
                if row["schedule"] == schedule
                and row["workers"] == workers
            ]

            record = {
                "schedule": schedule,
                "devices": args.devices,
                "workers": workers,
                "suite": args.suite,
                "trials": len(group),
            }

            for metric in metrics:

                values = [
                    float(row[metric])
                    for row in group
                ]

                low, high = bootstrap_ci(
                    values,
                    iterations=args.bootstrap_iterations,
                )

                record[f"{metric}_mean"] = (
                    statistics.mean(values)
                )

                record[f"{metric}_ci_low"] = low
                record[f"{metric}_ci_high"] = high

            summary.append(record)

    summary_file = output / "summary.csv"

    with summary_file.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(summary[0]),
        )
        writer.writeheader()
        writer.writerows(summary)

    print("\nPHASE 15 RESULTS")
    print("-" * 70)

    for row in summary:

        print(
            f"{row['schedule']:16s} "
            f"workers={row['workers']:2d} "
            f"latency_diff="
            f"{row['latency_difference_ms_mean']:+.3f} ms "
            f"queue_diff="
            f"{row['queue_difference_ms_mean']:+.3f} ms "
            f"full_diff="
            f"{row['full_difference_mean']:+.1f}"
        )

    print("\nSaved:")
    print(trials_file)
    print(summary_file)


def main():

    parser = argparse.ArgumentParser(
        description="Phase 15 gateway scheduling experiment"
    )

    parser.add_argument(
        "--output",
        default="results/phase15_gateway_scheduling",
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
        "--repeats",
        type=int,
        default=100,
    )

    parser.add_argument(
        "--workers",
        type=int,
        nargs="+",
        default=[4, 8],
    )

    parser.add_argument(
        "--suite",
        choices=["pqc", "hybrid"],
        default="pqc",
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
        "--lifetime",
        type=float,
        default=120.0,
    )

    parser.add_argument(
        "--max-renewals",
        type=int,
        default=8,
    )

    parser.add_argument(
        "--max-age",
        type=float,
        default=60.0,
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=2026,
    )

    parser.add_argument(
        "--summary-csv",
        default=None,
    )

    parser.add_argument(
        "--bootstrap-iterations",
        type=int,
        default=2000,
    )

    args = parser.parse_args()

    if args.repeats < 1:
        parser.error("--repeats must be positive")

    if args.jitter < 0:
        parser.error("--jitter cannot be negative")

    run_experiment(args)


if __name__ == "__main__":
    main()
