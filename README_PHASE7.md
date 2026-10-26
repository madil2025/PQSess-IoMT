# Phase 7 — Gateway capacity and session recovery (research prototype)

Phase 7 extends Phases 1–6 and does not overwrite their results.

## Commands

```bash
conda activate pqc_iomt
python -m pip install -r requirements.txt
python -m pytest tests/ -q
python -m pqc_iomt.phase7 --devices 100 200 300 400 500 --workers 1 2 4 8 16 --repeats 20 --sessions 20 --interval 5 --lifetime 120 --loss 0 --summary-csv results/phase5/summary.csv
cat results/phase7/summary.csv
cat results/phase7/recovery_checks.json
```

Use `--repeats 2 --devices 100 500 --workers 1 4 16` for a faster smoke test.

Output files: `trials.csv`, `summary.csv`, `recovery_checks.json`, and `metadata.json`.

### Interpretation

The network model is synthetic and not an actual socket-based or OMNeT++ experiment.
It uses a chronological FCFS worker-availability queue with synthetic propagation,
serialization, cryptographic service costs, packet loss, and retries.
`mean_queue_ms` is modeled waiting time. `mean_crypto_service_ms` is calibrated
from Phase 5 (including OpenSSL CLI overhead). `worker_occupancy_ratio` includes
network delay, so it is NOT CPU utilization. `throughput_success_per_s` is
successful requests divided by simulated completion makespan.

`periodic_matched` and `time_aware` deliberately use the same full-rekey cadence
in this deterministic workload. No superiority of the time-aware policy is
claimed over this equivalent periodic policy.

The compromise experiment exposes a past chain secret and then performs a fresh
full authenticated KEM handshake with intact signing credentials. It verifies
that a new independent chain secret is established. It does NOT prove
post-compromise security, model an attacker retaining endpoint access, or
handle identity signing key compromise. Protocol crash recovery and distributed
atomic state synchronization remain unresolved.
