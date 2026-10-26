
"""Phase 6: security checks and discrete-event network/scalability model.

Network timing, losses and queueing are SIMULATED, not measured on a network.
Full cryptographic costs are calibrated from user-supplied Phase 2 or Phase 5
results, or explicit configurable assumptions. No formal verification is claimed.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import statistics
import heapq
import time

from pathlib import Path

from .phase5 import TimeAwareSessionManager


POLICIES = (
    "always_full",
    "session_renewal",
    "time_aware",
)


def p95(x):
    a = sorted(x)
    return a[max(0, math.ceil(.95 * len(a)) - 1)]


def security_checks(suite="pqc"):
    """Executable adversarial checks against in-process Phase 4/5 protocol.

    They test particular failure cases, not a security proof. Each test uses
    a fresh manager, so failures do not contaminate subsequent checks.
    """

    checks = {}

    def check(name, fn):
        try:
            fn()
            checks[name] = "PASS"
        except Exception as e:
            checks[name] = "FAIL: " + repr(e)

    def must_reject(fn):
        try:
            fn()
        except ValueError:
            return

        raise AssertionError("request was accepted")

    def replay():
        m = TimeAwareSessionManager(suite=suite)
        m.full(1000)

        nonce = b"R" * 32

        m.renew(1001, client_nonce=nonce)

        must_reject(
            lambda: m.renew(
                1002,
                client_nonce=nonce,
            )
        )

    def forged_client():
        m = TimeAwareSessionManager(suite=suite)
        m.full(1000)

        must_reject(
            lambda: m.renew(
                1001,
                alter_client_proof=True,
            )
        )

    def forged_server():
        m = TimeAwareSessionManager(suite=suite)
        m.full(1000)

        must_reject(
            lambda: m.renew(
                1001,
                alter_server_proof=True,
            )
        )

    def expired():
        m = TimeAwareSessionManager(
            suite=suite,
            lifetime=10,
        )

        m.full(1000)

        must_reject(
            lambda: m.renew(1010)
        )

        assert m.connect_policy(1010)["mode"] == "full"

    def revoked():
        m = TimeAwareSessionManager(suite=suite)

        m.full(1000)
        m.revoke()

        must_reject(
            lambda: m.renew(1001)
        )

        must_reject(
            lambda: m.connect_policy(1001)
        )

    def ratchet():
        m = TimeAwareSessionManager(suite=suite)

        a = m.full(1000)
        b = m.renew(1001)

        assert a["session_key"] != b["session_key"]

        assert (
            m.state["client_secret"]
            == m.state["server_secret"]
        )

    def no_commit_on_failure():
        m = TimeAwareSessionManager(suite=suite)

        m.full(1000)

        before = (
            m.state["counter"],
            m.state["client_secret"],
        )

        must_reject(
            lambda: m.renew(
                1001,
                alter_server_proof=True,
            )
        )

        assert (
            m.state["counter"],
            m.state["client_secret"],
        ) == before

    for name, fn in [
        ("replay_nonce", replay),
        ("forged_client_proof", forged_client),
        ("forged_server_proof", forged_server),
        ("expired_credential", expired),
        ("revoked_context", revoked),
        ("key_changes", ratchet),
        ("no_commit_on_bad_proof", no_commit_on_failure),
    ]:
        check(name, fn)

    # Known limitations are marked unverified.
    checks["post_compromise_recovery"] = "NOT ESTABLISHED"
    checks["crash_atomicity_and_retransmission"] = "NOT ESTABLISHED"
    checks["formal_mutual_authentication_proof"] = "NOT ESTABLISHED"

    return checks


def load_costs(summary_csv=None):
    """Load authentication costs for the simulation.

    Supported formats:

    Phase 2:
        suite, mean_ms, mean_handshake_bytes

    Phase 5:
        suite, policy, lifetime_s, sessions,
        median_total_ms, mean_total_bytes

    Phase 2 updates full authentication costs only.
    Renewal costs remain at the existing default values.

    Phase 5 uses the original cost calculations.
    """

    # Original Phase 12 simulation assumptions.
    # These are not new cryptographic measurements.
    costs = {
        "pqc": {
            "full_ms": 48.0,
            "renew_ms": 0.05,
            "full_bytes": 10627,
            "renew_bytes": 514,
        },
        "hybrid": {
            "full_ms": 49.0,
            "renew_ms": 0.05,
            "full_bytes": 10874,
            "renew_bytes": 517,
        },
    }

    if summary_csv is None:
        return costs

    with open(summary_csv, newline="") as f:
        reader = csv.DictReader(f)
        fields = set(reader.fieldnames or [])
        rows = list(reader)

    # -------------------------------------------------
    # Phase 2: latest mutual-authentication measurements
    # -------------------------------------------------
    phase2_fields = {
        "suite",
        "mean_ms",
        "mean_handshake_bytes",
    }

    if phase2_fields.issubset(fields):

        for row in rows:
            suite = row["suite"]

            if suite not in costs:
                continue

            full_ms = float(row["mean_ms"])
            full_bytes = float(
                row["mean_handshake_bytes"]
            )

            if (
                not math.isfinite(full_ms)
                or not math.isfinite(full_bytes)
                or full_ms <= 0
                or full_bytes <= 0
            ):
                raise ValueError(
                    f"Invalid Phase 2 costs for {suite}"
                )

            costs[suite]["full_ms"] = full_ms
            costs[suite]["full_bytes"] = int(
                round(full_bytes)
            )

        missing = [
            suite
            for suite in costs
            if not any(
                row["suite"] == suite
                for row in rows
            )
        ]

        if missing:
            raise ValueError(
                "Missing Phase 2 measurements for: "
                + ", ".join(missing)
            )

        return costs

    # -------------------------------------------------
    # Phase 5: original session-management measurements
    # -------------------------------------------------
    phase5_fields = {
        "suite",
        "policy",
        "lifetime_s",
        "sessions",
        "median_total_ms",
        "mean_total_bytes",
    }

    if phase5_fields.issubset(fields):

        for suite in costs:

            full = next(
                (
                    row
                    for row in rows
                    if row.get("suite") == suite
                    and row.get("policy") == "always_full"
                    and int(row.get("lifetime_s", 0)) == 120
                ),
                None,
            )

            renew = next(
                (
                    row
                    for row in rows
                    if row.get("suite") == suite
                    and row.get("policy") == "session_renewal"
                    and int(row.get("lifetime_s", 0)) == 120
                ),
                None,
            )

            if full is None or renew is None:
                raise ValueError(
                    f"Missing Phase 5 calibration for {suite}"
                )

            n = int(full["sessions"])

            if n <= 1:
                raise ValueError(
                    "Phase 5 calibration requires sessions > 1"
                )

            full_ms = (
                float(full["median_total_ms"]) / n
            )

            renew_ms = max(
                0.0,
                (
                    float(renew["median_total_ms"])
                    - full_ms
                ) / (n - 1),
            )

            full_bytes = (
                float(full["mean_total_bytes"]) / n
            )

            renew_bytes = (
                float(renew["mean_total_bytes"])
                - full_bytes
            ) / (n - 1)

            costs[suite] = {
                "full_ms": full_ms,
                "renew_ms": renew_ms,
                "full_bytes": int(round(full_bytes)),
                "renew_bytes": int(round(renew_bytes)),
            }

        return costs

    raise ValueError(
        "Unsupported summary CSV format. "
        "Expected Phase 2 or Phase 5 summary."
    )


def simulate(
    devices=50,
    sessions=20,
    interval=5,
    lifetime=120,
    policy="session_renewal",
    suite="pqc",
    loss=0.01,
    one_way_ms=10,
    bandwidth_kbps=1000,
    gateway_workers=4,
    seed=42,
    costs=None,
    max_renewals=8,
    max_age=60,
):
    """Discrete-event FCFS gateway queue, per-attempt independent packet loss.

    Each handshake has two logical messages; failed attempts retransmit up to
    three times. This is an abstract traffic model, not an OMNeT++ experiment.
    """

    if not (
        1 <= devices <= 10000
        and 1 <= sessions <= 1000
        and interval > 0
        and lifetime > 0
        and 0 <= loss < 1
        and one_way_ms >= 0
        and bandwidth_kbps > 0
        and gateway_workers >= 1
    ):
        raise ValueError("invalid simulation parameters")

    if policy not in POLICIES or suite not in (
        "pqc",
        "hybrid",
    ):
        raise ValueError("invalid policy or suite")

    rng = random.Random(seed)

    c = (costs or load_costs())[suite]

    workers = [0.0] * gateway_workers
    heapq.heapify(workers)

    times = []
    wire = 0
    failures = 0
    full = 0
    renew = 0
    attempts = 0

    # Identical arrival schedule across policies.
    for j in range(sessions):

        for device in range(devices):

            arrival = (
                j * interval * 1000
                + device * interval * 1000 / devices
            )

            last_full = (
                j // max(
                    1,
                    math.ceil(lifetime / interval),
                )
            ) * max(
                1,
                math.ceil(lifetime / interval),
            )

            expired = j == last_full

            age = (j - last_full) * interval

            if policy == "always_full":
                is_full = True

            elif policy == "session_renewal":
                is_full = expired

            else:
                period = min(
                    max(
                        1,
                        math.ceil(lifetime / interval),
                    ),
                    max_renewals + 1,
                    max(
                        1,
                        math.ceil(max_age / interval),
                    ),
                )

                is_full = j % period == 0

            full += int(is_full)
            renew += int(not is_full)

            size = (
                c["full_bytes"]
                if is_full
                else c["renew_bytes"]
            )

            crypto = (
                c["full_ms"]
                if is_full
                else c["renew_ms"]
            )

            available = heapq.heappop(workers)
            begin = max(arrival, available)

            duration = 0.0
            ok = False

            for attempt in range(3):

                attempts += 1
                wire += size

                # Simulated delay, serialization and processing.
                duration += (
                    2 * one_way_ms
                    + 8 * size / bandwidth_kbps
                    + crypto
                )

                if (
                    rng.random() >= loss
                    and rng.random() >= loss
                ):
                    ok = True
                    break

                duration += 2 * one_way_ms

            if not ok:
                failures += 1

            end = begin + duration
            heapq.heappush(workers, end)

            times.append(end - arrival)

    return {
        "devices": devices,
        "sessions": sessions,
        "policy": policy,
        "suite": suite,
        "lifetime_s": lifetime,
        "loss": loss,
        "one_way_ms": one_way_ms,
        "gateway_workers": gateway_workers,
        "mean_latency_ms": round(
            statistics.mean(times), 4
        ),
        "median_latency_ms": round(
            statistics.median(times), 4
        ),
        "p95_latency_ms": round(
            p95(times), 4
        ),
        "total_wire_bytes": wire,
        "failed_requests": failures,
        "full_count": full,
        "renew_count": renew,
        "attempts": attempts,
    }


def run(
    output="results/phase6",
    devices=(10, 50, 100, 500),
    losses=(0, 0.01, 0.05),
    repeats=3,
    sessions=20,
    interval=5,
    lifetime=120,
    one_way_ms=10,
    gateway_workers=4,
    summary_csv=None,
):

    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)

    costs = load_costs(summary_csv)

    checks = {
        suite: security_checks(suite)
        for suite in ("pqc", "hybrid")
    }

    (out / "security_checks.json").write_text(
        json.dumps(checks, indent=2)
    )

    rows = []

    for n in devices:
        for loss in losses:
            for suite in ("pqc", "hybrid"):
                for policy in POLICIES:
                    for trial in range(repeats):

                        result = simulate(
                            n,
                            sessions,
                            interval,
                            lifetime,
                            policy,
                            suite,
                            loss,
                            one_way_ms,
                            gateway_workers=gateway_workers,
                            seed=42 + trial,
                            costs=costs,
                        )

                        result["trial"] = trial + 1
                        rows.append(result)

    with (out / "trials.csv").open(
        "w",
        newline="",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0]),
        )

        writer.writeheader()
        writer.writerows(rows)

    summary = []

    for n in devices:
        for loss in losses:
            for suite in ("pqc", "hybrid"):
                for policy in POLICIES:

                    group = [
                        row
                        for row in rows
                        if (
                            row["devices"],
                            row["loss"],
                            row["suite"],
                            row["policy"],
                        ) == (
                            n,
                            loss,
                            suite,
                            policy,
                        )
                    ]

                    summary.append({
                        "devices": n,
                        "loss": loss,
                        "suite": suite,
                        "policy": policy,
                        "repeats": repeats,
                        "mean_latency_ms": round(
                            statistics.mean(
                                row["mean_latency_ms"]
                                for row in group
                            ),
                            4,
                        ),
                        "mean_p95_latency_ms": round(
                            statistics.mean(
                                row["p95_latency_ms"]
                                for row in group
                            ),
                            4,
                        ),
                        "mean_wire_bytes": round(
                            statistics.mean(
                                row["total_wire_bytes"]
                                for row in group
                            ),
                            2,
                        ),
                        "mean_failed_requests": round(
                            statistics.mean(
                                row["failed_requests"]
                                for row in group
                            ),
                            3,
                        ),
                        "full_count": group[0]["full_count"],
                    })

    with (out / "summary.csv").open(
        "w",
        newline="",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(summary[0]),
        )

        writer.writeheader()
        writer.writerows(summary)

    metadata = {
        "type": "discrete-event synthetic network model",
        "calibration_source": (
            str(summary_csv)
            if summary_csv
            else "original default assumptions"
        ),
        "costs": costs,
        "devices": list(devices),
        "losses": list(losses),
        "repeats": repeats,
        "sessions": sessions,
        "interval": interval,
        "lifetime": lifetime,
        "one_way_ms": one_way_ms,
        "gateway_workers": gateway_workers,
        "limitations": [
            "Network latency and packet loss are synthetic assumptions, not measured",
            "Gateway queue is FCFS and assumes independent packet losses",
            "All policies use the same arrival schedule but may have different security guarantees",
            "No actual network packets, energy, device hardware, or formal verification",
            "In-process attack tests cannot establish protocol-wide security",
            "Phase 2 calibration updates full authentication only; renewal uses existing defaults",
        ],
        "timestamp_utc": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ",
            time.gmtime(),
        ),
    }

    (out / "metadata.json").write_text(
        json.dumps(metadata, indent=2)
    )

    return summary, checks


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--devices",
        type=int,
        nargs="+",
        default=[10, 50, 100, 500],
    )

    parser.add_argument(
        "--losses",
        type=float,
        nargs="+",
        default=[0, 0.01, 0.05],
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=3,
    )

    parser.add_argument(
        "--sessions",
        type=int,
        default=20,
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=5,
    )

    parser.add_argument(
        "--lifetime",
        type=int,
        default=120,
    )

    parser.add_argument(
        "--one-way-ms",
        type=float,
        default=10,
    )

    parser.add_argument(
        "--gateway-workers",
        type=int,
        default=4,
    )

    parser.add_argument(
        "--summary-csv",
        default=None,
    )

    parser.add_argument(
        "--output",
        default="results/phase6",
    )

    args = parser.parse_args()

    summary, checks = run(
        args.output,
        args.devices,
        args.losses,
        args.repeats,
        args.sessions,
        args.interval,
        args.lifetime,
        args.one_way_ms,
        args.gateway_workers,
        args.summary_csv,
    )

    print(
        "Security checks:",
        json.dumps(checks, indent=2),
    )

    print(
        "Network simulation completed:",
        len(summary),
        "configurations",
    )

    print(
        "Summary:",
        str(Path(args.output) / "summary.csv"),
    )


if __name__ == "__main__":
    main()
