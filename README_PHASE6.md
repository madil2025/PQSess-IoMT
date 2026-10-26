# Phase 6 — Security tests and synthetic network/scalability simulation

This package extends the Phase 5 implementation. **This is not a real network experiment or formal protocol proof.** It includes reproducible negative security tests and a discrete-event gateway queueing simulation with independently simulated packet loss and retransmission.

## Installation and validation

```bash
conda activate pqc_iomt
python -m pip install -r requirements.txt
python -m pytest tests/ -q
```

## Short smoke test

```bash
python -m pqc_iomt.phase6 --devices 10 --losses 0 0.01 --repeats 1 --sessions 5 --summary-csv results/phase5/summary.csv
```

## Full Phase 6 simulation

```bash
python -m pqc_iomt.phase6 --devices 10 50 100 500 --losses 0 0.01 0.05 --repeats 20 --sessions 20 --interval 5 --lifetime 120 --one-way-ms 10 --gateway-workers 4 --summary-csv results/phase5/summary.csv
cat results/phase6/summary.csv
cat results/phase6/security_checks.json
```

Outputs: `results/phase6/trials.csv`, `summary.csv`, `security_checks.json`, `metadata.json`.

**Interpretation:** Report these as synthetic, parameterized network simulations. Latency and byte values are based on Phase 5 calibration, plus hypothetical gateway queueing and packet loss. No OMNeT++, actual network transport, real IoMT device CPU/energy measurement, or protocol proof is included. The attack tests demonstrate selected local failure handling, not comprehensive security. Session-secret compromise remains an unresolved threat for renewal-only sessions.

**Model caveats:** This model assumes independent packet loss for two messages per authentication and a three-attempt maximum, with simple retransmission delay. It does not implement real distributed session state or TCP/UDP. The time-aware model approximates renewal-count and age limits for a regular request schedule. For publication-quality results, independently validate the model against a network emulator and use a real message-level protocol with explicit rollback and retransmission.
