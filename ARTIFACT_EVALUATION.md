# PQSess-IoMT Artifact Evaluation

## 1. Overview

This artifact contains the implementation, security tests,
formal models, and experimental results for PQSess-IoMT.

The framework supports post-quantum and hybrid authentication,
authenticated session renewal, and risk-adaptive re-authentication.

The experiments evaluate authentication overhead, gateway
latency, session compromise exposure, and protocol security.

## 2. Requirements

The experiments were developed using:

- Ubuntu Linux
- Python 3.11
- OpenSSL 3.5
- Python cryptographic libraries
- Pytest
- Tamarin prover for formal verification

OpenSSL must support ML-KEM-768 and ML-DSA-65.

Install Python dependencies:

```bash
python -m pip install -r requirements.txt
```

## 3. Run the Security Tests

From the repository root:

```bash
python -m pytest tests -q
```

The verified development version passed 140 tests.

The tests cover authentication, key establishment,
session renewal, replay protection, revocation,
expiration, and session-state handling.

## 4. Cryptographic Benchmarks

Run the full-authentication benchmark:

```bash
python -m pqc_iomt.phase2 \
  --repeats 100 \
  --warmup 3 \
  --output results/phase2_mutual_auth
```

The reference results are available in:

```text
artifact_results/cryptographic/
```

Cryptographic timings are measured through local
software execution without physical network delay.

## 5. Gateway Experiments

The gateway simulator evaluates four policies:

1. Always-full authentication
2. Session-renewal authentication
3. Periodic-matched authentication
4. Risk-adaptive authentication

Run the main experiment:

```bash
bash run_paper_experiments.sh main
```

Run extended scalability experiments:

```bash
bash run_paper_experiments.sh scalability
```

Other available experiments:

```bash
bash run_paper_experiments.sh sensitivity
bash run_paper_experiments.sh false-alert
```

These experiments may take considerable time.

The experiment runner uses the Phase 2
mutual-authentication measurements for
full-authentication cost calibration.

The renewal processing cost used in the
gateway simulation is 0.05 ms.

## 6. Published Gateway Results

The reference experimental results are organized as follows:

```text
artifact_results/
├── cryptographic/
├── gateway/
├── scalability/
│   ├── 750_devices/
│   └── 1000_devices/
├── recovery/
└── tls/
```

The gateway directories contain trial-level
results, paired comparisons, and experiment metadata.

The reported gateway latency is simulated.
The workload includes synthetic device requests,
attack events, and security alerts.

## 7. Session Recovery

The session recovery experiments evaluate:

- Normal renewal
- Lost server response
- Lost acknowledgment
- Lost confirmation
- Retry exhaustion

The reference results are available in:

```text
artifact_results/recovery/summary.csv
```

The reliable-renewal extension uses four messages
and is evaluated separately from the original
three-message session renewal.

## 8. Native TLS 1.3 Benchmark

The native TLS benchmark source is:

```text
phase17_tls_native.c
```

The reference measurements are available in:

```text
artifact_results/tls/native_trials.csv
artifact_results/tls/psk_trials.csv
```

The values reported in the paper's TLS comparison
are taken from `psk_trials.csv`.

The benchmark evaluates X25519 and
X25519MLKEM768 with native OpenSSL 3.5.

The connections use in-memory BIOs and do not
measure TCP or network latency.

The TLS benchmark uses classical certificate
authentication and does not provide an equivalent
post-quantum signature-authentication comparison.

## 9. Formal Security Analysis

The Tamarin models are available in:

```text
formal/phase14/
```

The models examine authentication, replay protection,
revocation, key compromise, and session recovery.

The combined model considers two consecutive
renewals. The verification results apply to the
symbolic models and their assumptions.

## 10. Limitations

PQSess is a research prototype.

The experiments do not represent deployment
on physical IoMT devices.

Gateway latency is obtained from simulation
using measured cryptographic costs.

The attack events and security alerts are synthetic.

Session renewal cannot restore secrecy after
compromise of the existing chain key.

The results do not establish protection against
persistent endpoint compromise or physical
side-channel attacks.
