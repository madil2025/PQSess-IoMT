# Phase 10 — Trace replay and gateway-model audit

This phase extends Phases 1–9 and keeps their files unchanged. It is a **synthetic**
model with a reproducible request trace, per-request accounting, and matched baselines.
It does not claim a real intrusion detector, network experiment, or formal security proof.

## Setup and tests

```bash
conda activate pqc_iomt
python -m pip install -r requirements.txt
python -m pytest tests/ -q
```

## Full sweep

```bash
python -m pqc_iomt.phase10 \
  --devices 100 500 --repeats 100 --sessions 20 --interval 5 \
  --workers 4 8 16 --sensitivities 0 0.5 0.8 0.95 1 \
  --false-alert-rates 0 0.02 0.10 --attack-rate 0.15 \
  --lifetime 120 --max-renewals 8 --max-age 60 \
  --summary-csv results/phase5/summary.csv
```

Full sweep: 2 device populations × 3 worker counts × 5 sensitivities ×
3 false-alert rates × 2 suites × 4 policies = **360 configurations**, with
100 paired trials each. Synthetic traces are saved under `results/phase10/traces/`.

For a small, fully inspectable example:

```bash
python -m pqc_iomt.phase10 --devices 10 --repeats 1 --sessions 5 \
  --workers 2 --sensitivities 0.8 --false-alert-rates 0.02 \
  --request-log --output results/phase10_debug
```

## External event traces

To replay a user-supplied CSV:

```bash
python -m pqc_iomt.phase10 --trace-csv my_trace.csv --workers 4 8 \
  --sensitivities 0.5 0.8 0.95 --false-alert-rates 0.02
```

Required columns: `device,session,arrival_ms,attacked,revoked,risk_score`.
The `risk_score` is a **uniform threshold variate** for sensitivity simulation,
not a real-world classifier probability. To use measured IDS scores, the
alert rule and evaluation methodology must be adapted and calibrated.

## Interpretation and audit

- `trials.csv`: matched trial-level results, including mean queue, CPU, network,
  utilization, throughput, rejection counts, and compromised-renewal proxy.
- `summary.csv`: averages across paired trials; no confidence intervals are claimed.
- `trace_manifest.json`: SHA-256 hashes of each exact replayed trace.
- `request_logs/` (optional): each request's arrival, mode, worker, queue delay,
  modeled CPU time, network time, and end-to-end latency.
- The invariant `latency = queue + CPU + network` is checked per request.
- Rejected requests are excluded from successful-request latency; their number
  is explicitly reported. Comparisons should report both rejection and latency.
- An adaptive policy can redistribute costly full handshakes over time and
  reduce queueing in an overloaded system even with higher total service cost;
  this is not by itself proof of an error or superior system-wide efficiency.

## Limits

The input can be an actual external event sequence, but the simulator remains
synthetic. It does not execute the Phase-4 cryptographic handshake for each
request; `load_costs` provides fixed calibrated operation costs. Recovery is
still a one-time-compromise **assumption**, not verified post-compromise security.
