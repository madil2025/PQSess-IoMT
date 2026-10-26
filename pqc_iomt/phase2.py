"""
Phase 2: Authenticated ephemeral handshake benchmarks.

Research prototype only.
Uses fresh ML-KEM and X25519 key-establishment
values and mutual authentication.

The experiment executes both endpoints in one
process. It is not a deployed network protocol.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import time

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import (
    x25519,
    ed25519,
)

from cryptography.hazmat.primitives import (
    serialization,
    hashes,
)

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import (
    generate_keypair,
    sign,
    verify,
    canonical,
    b64,
    encapsulate,
    decapsulate,
)


def raw_pub(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def derive_session(
    secret: bytes,
    transcript: bytes,
    suite: str,
) -> bytes:

    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=hashlib.sha384(transcript).digest(),
        info=b"PQC-IOMT-phase2|" + suite.encode(),
    ).derive(secret)


def pack_secret(*secrets: bytes) -> bytes:

    return b"".join(
        len(secret).to_bytes(2, "big") + secret
        for secret in secrets
    )


class Identity:

    def __init__(self, name: str, pq: bool):

        self.name = name

        self.ed_private = (
            ed25519.Ed25519PrivateKey.generate()
        )

        self.ed_public = self.ed_private.public_key()

        if pq:
            self.pq_private, self.pq_public = (
                generate_keypair("ML-DSA-65")
            )
        else:
            self.pq_private = None
            self.pq_public = None

    def authenticate(
        self,
        data: bytes,
        suite: str,
    ):

        classical = (
            self.ed_private.sign(data)
            if suite in ("classical", "hybrid")
            else b""
        )

        quantum = (
            sign(self.pq_private, data)
            if suite in ("pqc", "hybrid")
            else b""
        )

        return classical, quantum

    def verify_peer(
        self,
        peer,
        data: bytes,
        signatures,
        suite: str,
    ):

        classical, quantum = signatures

        if suite in ("classical", "hybrid"):

            peer.ed_public.verify(
                classical,
                data,
            )

        if suite in ("pqc", "hybrid"):

            if peer.pq_public is None:
                raise ValueError(
                    "Peer ML-DSA public key missing"
                )

            if not verify(
                peer.pq_public,
                data,
                quantum,
            ):
                raise ValueError(
                    "Peer ML-DSA verification failed"
                )

        return True

    def check(
        self,
        data: bytes,
        signatures,
        suite: str,
    ):
        """
        Retained for compatibility with
        existing experimental tests.
        """

        return self.verify_peer(
            self,
            data,
            signatures,
            suite,
        )


def run_handshake(
    suite: str,
    initiator: Identity,
    responder: Identity,
) -> dict:

    """
    Authenticated ephemeral key establishment.

    The responder generates a fresh ML-KEM
    key pair for each full handshake.

    Both parties authenticate the transcript
    and confirm the established session key.

    Identity public keys are assumed to have
    been authenticated during registration.
    """

    if suite not in (
        "classical",
        "pqc",
        "hybrid",
    ):
        raise ValueError(
            "Unknown cryptographic suite"
        )

    start = time.perf_counter_ns()

    nonce_i = os.urandom(32)
    nonce_r = os.urandom(32)

    extra = {}

    secrets_i = []
    secrets_r = []

    # -------------------------------------------------
    # Classical ephemeral key establishment
    # -------------------------------------------------

    if suite in ("classical", "hybrid"):

        private_i = (
            x25519.X25519PrivateKey.generate()
        )

        private_r = (
            x25519.X25519PrivateKey.generate()
        )

        public_i = raw_pub(private_i)
        public_r = raw_pub(private_r)

        extra.update({
            "x25519_i": b64(public_i),
            "x25519_r": b64(public_r),
        })

        secret_i = private_i.exchange(
            private_r.public_key()
        )

        secret_r = private_r.exchange(
            private_i.public_key()
        )

        secrets_i.append(secret_i)
        secrets_r.append(secret_r)

    # -------------------------------------------------
    # Post-quantum ephemeral key establishment
    # -------------------------------------------------

    if suite in ("pqc", "hybrid"):

        kem_sk, kem_pk = generate_keypair(
            "ML-KEM-768"
        )

        kem_ct, secret_i = encapsulate(
            kem_pk
        )

        secret_r = decapsulate(
            kem_sk,
            kem_ct,
        )

        extra.update({
            "kem_public": b64(kem_pk),
            "kem_ciphertext": b64(kem_ct),
        })

        secrets_i.append(secret_i)
        secrets_r.append(secret_r)

    # -------------------------------------------------
    # Authenticated handshake transcript
    # -------------------------------------------------

    transcript = canonical({
        "version": "PQC-IOMT-PHASE2-EXPERIMENT-v1",
        "suite": suite,
        "initiator": initiator.name,
        "responder": responder.name,
        "nonce_i": b64(nonce_i),
        "nonce_r": b64(nonce_r),
        **extra,
    })

    # -------------------------------------------------
    # Digital signatures
    # -------------------------------------------------

    initiator_data = (
        b"initiator|" + transcript
    )

    responder_data = (
        b"responder|" + transcript
    )

    sig_i = initiator.authenticate(
        initiator_data,
        suite,
    )

    sig_r = responder.authenticate(
        responder_data,
        suite,
    )

    # Server verifies the device signature.

    responder.verify_peer(
        initiator,
        initiator_data,
        sig_i,
        suite,
    )

    # Device verifies the server signature.

    initiator.verify_peer(
        responder,
        responder_data,
        sig_r,
        suite,
    )

    # -------------------------------------------------
    # Session-key derivation
    # -------------------------------------------------

    key_i = derive_session(
        pack_secret(*secrets_i),
        transcript,
        suite,
    )

    key_r = derive_session(
        pack_secret(*secrets_r),
        transcript,
        suite,
    )

    if key_i != key_r:
        raise ValueError(
            "Session key mismatch"
        )

    # -------------------------------------------------
    # Responder-to-initiator key confirmation
    # -------------------------------------------------

    nonce_confirm_r = os.urandom(12)

    confirmation_r = AESGCM(key_r).encrypt(
        nonce_confirm_r,
        b"responder-key-confirm",
        transcript,
    )

    recovered_r = AESGCM(key_i).decrypt(
        nonce_confirm_r,
        confirmation_r,
        transcript,
    )

    if recovered_r != b"responder-key-confirm":
        raise ValueError(
            "Responder key confirmation failed"
        )

    # -------------------------------------------------
    # Initiator-to-responder key confirmation
    # -------------------------------------------------

    nonce_confirm_i = os.urandom(12)

    confirmation_i = AESGCM(key_i).encrypt(
        nonce_confirm_i,
        b"initiator-key-confirm",
        transcript,
    )

    recovered_i = AESGCM(key_r).decrypt(
        nonce_confirm_i,
        confirmation_i,
        transcript,
    )

    if recovered_i != b"initiator-key-confirm":
        raise ValueError(
            "Initiator key confirmation failed"
        )

    # -------------------------------------------------
    # Authentication completion
    # -------------------------------------------------

    handshake_bytes = (
        len(transcript)
        + sum(map(len, (*sig_i, *sig_r)))
        + len(nonce_confirm_r)
        + len(confirmation_r)
        + len(nonce_confirm_i)
        + len(confirmation_i)
    )

    duration_ms = (
        time.perf_counter_ns() - start
    ) / 1e6

    return {
        "suite": suite,
        "duration_ms": duration_ms,
        "handshake_bytes": handshake_bytes,
        "transcript": transcript,
        "initiator_signatures": sig_i,
        "responder_signatures": sig_r,
        "session_key": key_i,
    }


def benchmark(
    repeats=30,
    warmup=3,
    output="results/phase2",
):

    if repeats < 2 or warmup < 0:
        raise ValueError(
            "repeats >= 2 and warmup >= 0 required"
        )

    out = Path(output)
    out.mkdir(
        parents=True,
        exist_ok=True,
    )

    rows = []

    suites = (
        "classical",
        "pqc",
        "hybrid",
    )

    for suite in suites:

        initiator = Identity(
            "wearable-A",
            suite != "classical",
        )

        responder = Identity(
            "auth-server-B",
            suite != "classical",
        )

        for _ in range(warmup):

            run_handshake(
                suite,
                initiator,
                responder,
            )

        for trial in range(repeats):

            result = run_handshake(
                suite,
                initiator,
                responder,
            )

            rows.append({
                "suite": suite,
                "trial": trial + 1,
                "duration_ms": round(
                    result["duration_ms"],
                    6,
                ),
                "handshake_bytes":
                    result["handshake_bytes"],
            })

    with (
        out / "trials.csv"
    ).open("w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0]),
        )

        writer.writeheader()
        writer.writerows(rows)

    summary = []

    for suite in suites:

        sample = [
            row
            for row in rows
            if row["suite"] == suite
        ]

        values = sorted(
            row["duration_ms"]
            for row in sample
        )

        p95_index = max(
            0,
            min(
                len(values) - 1,
                math.ceil(0.95 * len(values)) - 1,
            ),
        )

        summary.append({
            "suite": suite,
            "repeats": repeats,
            "median_ms": round(
                statistics.median(values),
                4,
            ),
            "mean_ms": round(
                statistics.mean(values),
                4,
            ),
            "p95_ms": round(
                values[p95_index],
                4,
            ),
            "mean_handshake_bytes": round(
                statistics.mean(
                    row["handshake_bytes"]
                    for row in sample
                ),
                1,
            ),
        })

    with (
        out / "summary.csv"
    ).open("w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(summary[0]),
        )

        writer.writeheader()
        writer.writerows(summary)

    environment = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "openssl": subprocess.check_output(
            ["openssl", "version"],
            text=True,
        ).strip(),
        "repeats": repeats,
        "warmup": warmup,
        "limitations": [
            "In-process authentication benchmark",
            "PQC operations invoke OpenSSL subprocesses",
            "No physical network latency",
            "No device-side energy measurements",
            "Serialized material is not a complete wire protocol",
            "No crash-safe distributed session state",
        ],
    }

    (
        out / "environment.json"
    ).write_text(
        json.dumps(
            environment,
            indent=2,
        )
    )

    return summary


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--repeats",
        type=int,
        default=30,
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=3,
    )

    parser.add_argument(
        "--output",
        default="results/phase2",
    )

    args = parser.parse_args()

    for result in benchmark(
        args.repeats,
        args.warmup,
        args.output,
    ):
        print(result)