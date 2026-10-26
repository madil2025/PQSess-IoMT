# Phase 11 — Audit and paired evaluation

This phase is a **validation audit**, not a new security guarantee. It retains the Phase 10 simulation to ensure that the new results can be compared directly.

## Commands

```bash
conda activate pqc_iomt
python -m pytest tests/ -q
python -m pqc_iomt.phase11 --devices 100 500 --repeats 100 --sessions 20 --interval 5 --workers 4 8 16 --sensitivity 0.8 --false-alert-rate 0.02 --attack-rate 0.15 --lifetime 120 --max-renewals 8 --max-age 60 --summary-csv results/phase5/summary.csv --protocol-checks
```

For a short request-level run:

```bash
python -m pqc_iomt.phase11 --devices 10 --repeats 1 --sessions 5 --workers 2 --request-log --protocol-checks --output results/phase11_debug
```

For a user-supplied trace, use `--trace-csv path/to/trace.csv`. Columns: `device,session,arrival_ms,attacked,revoked,risk_score`. **Do not call such a trace real-world unless its provenance and labels are independently established.**

## Outputs

- `paired_comparisons.csv`: paired mean differences (comparison minus periodic_matched) and percentile bootstrap 95% intervals. Negative values favor the comparison only for metrics where lower is better.
- `trials.csv`: per-trial policy results.
- `request_diagnostics.json`: per-mode latency and queue accounting.
- `trace_manifest.json`: SHA-256 identifiers of common event traces.
- `protocol_conformance.json` (when enabled): *actual in-process* SessionManager `full` and `renew` operations for deterministic policy decisions; **not coupled to the queue simulator**.
- `request_logs/` (when enabled): per-request queue, crypto, network, and latency records.

## Important remaining limitations

1. Phase 10 treats network transmission as occupying a gateway worker, and can exaggerate gateway CPU contention.
2. It updates session state at request arrival, rather than on handshake completion; concurrent state transitions need a causal model.
3. Rejected requests have no modeled service cost.
4. Simulated session compromise is cleared by a full handshake *by assumption*, not by proof.
5. Alert scores and attacks are synthetic unless you supply externally validated traces.
6. Real cryptographic conformance does not constitute end-to-end network protocol integration, formal security verification, or post-compromise recovery proof.

The code intentionally reports these limitations rather than silently modifying Phase 10's model and breaking comparability. The next implementation priority is a causal event-driven simulator with separate CPU and network resources and state commit after authenticated completion.
