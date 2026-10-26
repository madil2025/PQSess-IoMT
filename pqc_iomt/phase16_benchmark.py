
"""
Phase 16: Reliable Renewal and Recovery Cost Evaluation

Compares:
1. Normal renewal
2. One lost server response
3. One lost client acknowledgment
4. One lost server confirmation
5. Retry exhaustion followed by fresh authentication

Measures:
- In-process execution time
- Renewal message count
- Serialized renewal payload bytes
- Additional retransmission cost

The initial full authentication is excluded from timing.
Fresh recovery authentication is included only in the
retry-exhaustion scenario.

This is an in-process experiment, not a network benchmark.
"""

from __future__ import annotations

import argparse
import csv
import statistics
import time

from pathlib import Path

from .phase16 import ReliableSession
from .phase4 import enc


SCENARIOS = (
    "normal",
    "response_loss",
    "ack_loss",
    "confirmation_loss",
    "retry_exhaustion",
)


def percentile(values, p):

    values = sorted(values)

    if not values:
        return 0.0

    index = max(
        0,
        min(
            len(values) - 1,
            int((len(values) - 1) * p),
        ),
    )

    return values[index]


def execute_scenario(manager, scenario):

    message_count = 0
    renewal_bytes = 0
    recovery_full_ms = 0.0

    def transmit(message):
        nonlocal message_count, renewal_bytes

        message_count += 1
        renewal_bytes += len(enc(message))

    start = time.perf_counter_ns()

    # Message 1: Client renewal request.
    request = manager.client_request()
    transmit(request)

    # Message 2: Server response.
    response = manager.server_response(request)
    transmit(response)

    if scenario == "response_loss":

        # The response was lost.
        # The client retransmits the same request.
        transmit(request)

        # Server returns its cached response.
        response = manager.server_response(request)
        transmit(response)

    # Message 3: Client acknowledgment.
    ack = manager.client_acknowledgment(response)
    transmit(ack)

    if scenario == "ack_loss":

        # First acknowledgment was lost.
        # Client retransmits the same acknowledgment.
        transmit(ack)

    if scenario == "retry_exhaustion":

        # Three unsuccessful acknowledgment deliveries.
        transmit(ack)
        transmit(ack)

        recovery_start = time.perf_counter_ns()

        manager.fresh_authentication()

        recovery_full_ms = (
            time.perf_counter_ns() - recovery_start
        ) / 1e6

        outcome = "fresh_recovery"

    else:

        # Server verifies ACK and commits the new key.
        confirmation = manager.server_commit(ack)
        transmit(confirmation)

        if scenario == "confirmation_loss":

            # Client did not receive the final confirmation.
            # It retransmits the authenticated ACK.
            transmit(ack)

            confirmation = manager.server_commit(ack)
            transmit(confirmation)

        # Client verifies confirmation and commits its key.
        manager.client_commit(confirmation)

        outcome = "renewed"

    duration_ms = (
        time.perf_counter_ns() - start
    ) / 1e6

    if not manager.synchronized():
        raise AssertionError(
            "Client and server session states differ"
        )

    return {
        "scenario": scenario,
        "outcome": outcome,
        "duration_ms": duration_ms,
        "renewal_messages": message_count,
        "renewal_payload_bytes": renewal_bytes,
        "recovery_full_ms": recovery_full_ms,
    }


def run(args):

    output = Path(args.output)

    output.mkdir(
        parents=True,
        exist_ok=True,
    )

    records = []

    for suite in args.suites:

        print(f"\nSuite: {suite}", flush=True)

        for scenario in SCENARIOS:

            print(
                f"Running: {scenario}",
                flush=True,
            )

            for trial in range(args.repeats):

                # Setup is excluded from the measured operation.
                manager = ReliableSession(suite)

                result = execute_scenario(
                    manager,
                    scenario,
                )

                records.append({
                    "suite": suite,
                    "trial": trial + 1,
                    **result,
                })

    trials_file = output / "trials.csv"

    with trials_file.open("w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(records[0]),
        )

        writer.writeheader()
        writer.writerows(records)

    summary = []

    for suite in args.suites:

        for scenario in SCENARIOS:

            group = [
                row for row in records
                if row["suite"] == suite
                and row["scenario"] == scenario
            ]

            times = [
                row["duration_ms"]
                for row in group
            ]

            summary.append({
                "suite": suite,
                "scenario": scenario,
                "trials": len(group),

                "mean_duration_ms":
                    statistics.mean(times),

                "median_duration_ms":
                    statistics.median(times),

                "p95_duration_ms":
                    percentile(times, 0.95),

                "mean_renewal_messages":
                    statistics.mean(
                        row["renewal_messages"]
                        for row in group
                    ),

                "mean_renewal_payload_bytes":
                    statistics.mean(
                        row["renewal_payload_bytes"]
                        for row in group
                    ),

                "mean_recovery_full_ms":
                    statistics.mean(
                        row["recovery_full_ms"]
                        for row in group
                    ),
            })

    summary_file = output / "summary.csv"

    with summary_file.open("w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(summary[0]),
        )

        writer.writeheader()
        writer.writerows(summary)

    print("\nPHASE 16 RELIABILITY COST RESULTS")
    print("-" * 105)

    for row in summary:

        print(
            f"{row['suite']:6s} "
            f"{row['scenario']:20s} "
            f"time={row['mean_duration_ms']:9.3f} ms "
            f"messages={row['mean_renewal_messages']:4.1f} "
            f"bytes={row['mean_renewal_payload_bytes']:8.1f} "
            f"recovery_full={row['mean_recovery_full_ms']:9.3f} ms"
        )

    print("\nSaved:")
    print(trials_file)
    print(summary_file)


def main():

    parser = argparse.ArgumentParser(
        description="Phase 16 reliability cost benchmark"
    )

    parser.add_argument(
        "--output",
        default="results/phase16_reliability",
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

    args = parser.parse_args()

    if args.repeats < 1:
        parser.error("--repeats must be positive")

    run(args)


if __name__ == "__main__":
    main()
