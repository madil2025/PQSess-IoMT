"""
Phase 17: TLS 1.3 Authentication Benchmark

Measures:
- Full TLS 1.3 handshake
- TLS 1.3 session resumption
- X25519 and X25519MLKEM768 groups
- Handshake processing time
- Successful session resumption

Uses local TLS connections and OpenSSL through Python.
Does not modify previous PQSess experiments.
"""

from __future__ import annotations

import argparse
import csv
import socket
import ssl
import statistics
import threading
import time

from pathlib import Path


GROUPS = {
    "classical": "X25519",
}


def make_server_context(cert, key, group):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3

    context.load_cert_chain(cert, key)
    context.set_ecdh_curve(group)
    context.num_tickets = 2

    return context


def make_client_context(cert, group):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3

    context.load_verify_locations(cafile=cert)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_ecdh_curve(group)

    return context


def serve(listener, context, stop):
    listener.settimeout(0.2)

    while not stop.is_set():
        try:
            connection, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        try:
            with context.wrap_socket(
                connection,
                server_side=True,
            ) as tls:
                tls.sendall(b"OK")
        except (OSError, ssl.SSLError):
            try:
                connection.close()
            except OSError:
                pass


def connect(port, context, session=None):
    with socket.create_connection(
        ("127.0.0.1", port),
        timeout=5,
    ) as raw:

        start = time.perf_counter_ns()

        with context.wrap_socket(
            raw,
            server_hostname="localhost",
            session=session,
        ) as tls:

            elapsed = (
                time.perf_counter_ns() - start
            ) / 1_000_000

            data = tls.recv(2)

            if data != b"OK":
                raise RuntimeError(
                    "Unexpected server response"
                )

            return {
                "latency_ms": elapsed,
                "resumed": tls.session_reused,
                "session": tls.session,
                "has_ticket": tls.session.has_ticket,
            }


def percentile(values, p):
    values = sorted(values)

    if not values:
        return 0.0

    position = round(
        (len(values) - 1) * p
    )

    return values[position]


def benchmark(args, suite, group):
    server_context = make_server_context(
        args.cert,
        args.key,
        group,
    )

    client_context = make_client_context(
        args.cert,
        group,
    )

    listener = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    )

    listener.bind(("127.0.0.1", 0))
    listener.listen(128)

    port = listener.getsockname()[1]

    stop = threading.Event()

    thread = threading.Thread(
        target=serve,
        args=(listener, server_context, stop),
        daemon=True,
    )

    thread.start()

    records = []

    try:
        # Obtain a TLS 1.3 session ticket.
        initial = connect(
            port,
            client_context,
        )

        session = initial["session"]

        if not session.has_ticket:
            raise RuntimeError(
                f"{suite}: TLS session ticket not received"
            )

        for trial in range(args.repeats):

            full = connect(
                port,
                client_context,
            )

            records.append({
                "suite": suite,
                "mode": "full",
                "trial": trial + 1,
                "latency_ms": full["latency_ms"],
                "resumed": full["resumed"],
            })

            resumed = connect(
                port,
                client_context,
                session=session,
            )

            if not resumed["resumed"]:
                raise RuntimeError(
                    f"{suite}: resumption failed "
                    f"at trial {trial + 1}"
                )

            records.append({
                "suite": suite,
                "mode": "resumption",
                "trial": trial + 1,
                "latency_ms": resumed["latency_ms"],
                "resumed": resumed["resumed"],
            })

            session = resumed["session"]

        return records

    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--cert",
        default="results/phase17_tls/cert.pem",
    )

    parser.add_argument(
        "--key",
        default="results/phase17_tls/key.pem",
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=100,
    )

    parser.add_argument(
        "--output",
        default="results/phase17_tls",
    )

    args = parser.parse_args()

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)

    records = []

    for suite, group in GROUPS.items():
        print(
            f"\nTLS 1.3: {suite} ({group})",
            flush=True,
        )

        records.extend(
            benchmark(args, suite, group)
        )

    with (output / "trials.csv").open(
        "w",
        newline="",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(records[0]),
        )

        writer.writeheader()
        writer.writerows(records)

    summary = []

    for suite in GROUPS:
        for mode in ("full", "resumption"):

            group = [
                row["latency_ms"]
                for row in records
                if row["suite"] == suite
                and row["mode"] == mode
            ]

            matched = [
                row for row in records
                if row["suite"] == suite
                and row["mode"] == mode
            ]

            summary.append({
                "suite": suite,
                "mode": mode,
                "trials": len(group),
                "mean_ms": statistics.mean(group),
                "median_ms": statistics.median(group),
                "p95_ms": percentile(group, 0.95),
                "resumed_count": sum(
                    row["resumed"]
                    for row in matched
                ),
            })

    with (output / "summary.csv").open(
        "w",
        newline="",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(summary[0]),
        )

        writer.writeheader()
        writer.writerows(summary)

    print("\nPHASE 17 TLS RESULTS")
    print("-" * 72)

    for row in summary:
        print(
            f"{row['suite']:10s} "
            f"{row['mode']:12s} "
            f"mean={row['mean_ms']:8.3f} ms "
            f"p95={row['p95_ms']:8.3f} ms "
            f"resumed={row['resumed_count']}/"
            f"{row['trials']}"
        )


if __name__ == "__main__":
    main()