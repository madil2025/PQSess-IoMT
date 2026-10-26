"""
Phase 14E: Explicit Client-Gateway Authentication

Research prototype for authenticated PQC and hybrid
key establishment.

Uses:
- ML-KEM-768
- ML-DSA-65
- X25519 and Ed25519 in hybrid mode
- HKDF-SHA-384
- AES-256-GCM

Models separate client and gateway messages.

This is an in-process experiment, not a deployed
network protocol or formal security proof.
"""

from __future__ import annotations

import os
import copy

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import (
    canonical,
    b64,
    unb64,
    generate_keypair,
    encapsulate,
    decapsulate,
    verify,
)

from .phase2 import (
    Identity,
    raw_pub,
    pack_secret,
    derive_session,
)


VERSION = "PQSess-Phase14E-v1"

SUPPORTED_SUITES = ("pqc", "hybrid")


def verify_peer_signature(
    peer,
    suite,
    role,
    transcript,
    signatures,
):
    """
    Verify signatures using the expected peer's
    pinned public keys.
    """

    message = role.encode() + b"|" + transcript

    classical_signature, pq_signature = signatures

    try:

        if suite == "hybrid":

            peer.ed_public.verify(
                classical_signature,
                message,
            )

        if suite in SUPPORTED_SUITES:

            if not verify(
                peer.pq_public,
                message,
                pq_signature,
            ):

                raise ValueError(
                    "Peer ML-DSA signature invalid"
                )

    except Exception as exc:

        raise ValueError(
            "Peer authentication failed"
        ) from exc

    return True


def corrupt_bytes(data):
    """
    Change one byte in an authentication message.
    """

    if not data:
        raise ValueError("Cannot modify empty data")

    return bytes([data[0] ^ 1]) + data[1:]


class Gateway:
    """
    Research gateway with pinned client identity.

    The gateway tracks previously completed
    client nonces to reject replay attempts.
    """

    def __init__(self, identity, expected_client):

        self.identity = identity

        self.expected_client = expected_client

        self.used_client_nonces = set()


def run_authenticated_exchange(
    client,
    gateway,
    suite="pqc",
    attack=None,
    client_nonce=None,
):
    """
    Execute an authenticated client-gateway exchange.

    Attack options:

    client_identity
    client_signature
    kem_ciphertext
    server_hello
    server_signature
    key_confirmation

    A previously accepted client nonce is rejected.

    Both endpoints use their own protocol state.
    """

    if suite not in SUPPORTED_SUITES:
        raise ValueError("Unsupported suite")

    # ------------------------------------------------
    # Message 1: ClientHello
    # ------------------------------------------------

    nonce_c = (
        os.urandom(32)
        if client_nonce is None
        else client_nonce
    )

    if len(nonce_c) != 32:
        raise ValueError("Invalid client nonce")

    client_x_private = None
    client_x_public = None

    if suite == "hybrid":

        client_x_private = (
            x25519.X25519PrivateKey.generate()
        )

        client_x_public = raw_pub(
            client_x_private
        )

    client_hello = {
        "version": VERSION,
        "suite": suite,
        "client": client.name,
        "gateway": gateway.identity.name,
        "nonce_c": b64(nonce_c),
        "x25519_client": (
            b64(client_x_public)
            if client_x_public is not None
            else None
        ),
    }

    transmitted_hello = copy.deepcopy(
        client_hello
    )

    if attack == "client_identity":

        transmitted_hello["client"] = (
            "unauthorized-device"
        )

    # ------------------------------------------------
    # Gateway receives ClientHello
    # ------------------------------------------------

    if transmitted_hello["version"] != VERSION:
        raise ValueError("Invalid protocol version")

    if transmitted_hello["suite"] != suite:
        raise ValueError("Suite mismatch")

    if (
        transmitted_hello["client"]
        != gateway.expected_client.name
    ):
        raise ValueError("Client identity mismatch")

    if (
        transmitted_hello["gateway"]
        != gateway.identity.name
    ):
        raise ValueError("Gateway identity mismatch")

    received_nonce = unb64(
        transmitted_hello["nonce_c"]
    )

    if len(received_nonce) != 32:
        raise ValueError("Invalid received nonce")

    nonce_id = transmitted_hello["nonce_c"]

    if nonce_id in gateway.used_client_nonces:

        raise ValueError(
            "Replayed authentication request"
        )

    # ------------------------------------------------
    # Message 2: GatewayHello
    # ------------------------------------------------

    nonce_s = os.urandom(32)

    kem_private, kem_public = generate_keypair(
        "ML-KEM-768"
    )

    server_x_private = None
    server_x_public = None

    if suite == "hybrid":

        server_x_private = (
            x25519.X25519PrivateKey.generate()
        )

        server_x_public = raw_pub(
            server_x_private
        )

    gateway_hello = {
        "version": VERSION,
        "suite": suite,
        "client": gateway.expected_client.name,
        "gateway": gateway.identity.name,
        "nonce_s": b64(nonce_s),
        "kem_public": b64(kem_public),
        "x25519_gateway": (
            b64(server_x_public)
            if server_x_public is not None
            else None
        ),
    }

    received_gateway_hello = copy.deepcopy(
        gateway_hello
    )

    if attack == "server_hello":

        received_gateway_hello["nonce_s"] = b64(
            os.urandom(32)
        )

    # ------------------------------------------------
    # Client checks GatewayHello
    # ------------------------------------------------

    if (
        received_gateway_hello["gateway"]
        != gateway.identity.name
    ):
        raise ValueError("Unexpected gateway")

    if (
        received_gateway_hello["client"]
        != client.name
    ):
        raise ValueError("Unexpected client identity")

    if (
        received_gateway_hello["suite"]
        != suite
    ):
        raise ValueError("Gateway suite mismatch")

    # ------------------------------------------------
    # Message 3: ClientFinish
    # ------------------------------------------------

    kem_ciphertext, client_kem_secret = (
        encapsulate(
            unb64(
                received_gateway_hello["kem_public"]
            )
        )
    )

    client_secrets = [client_kem_secret]

    if suite == "hybrid":

        peer_x_public = (
            x25519.X25519PublicKey.from_public_bytes(
                unb64(
                    received_gateway_hello[
                        "x25519_gateway"
                    ]
                )
            )
        )

        client_secrets.append(
            client_x_private.exchange(
                peer_x_public
            )
        )

    client_transcript = canonical({
        "client_hello": client_hello,
        "gateway_hello": received_gateway_hello,
        "kem_ciphertext": b64(kem_ciphertext),
    })

    client_signatures = client.authenticate(
        b"initiator|" + client_transcript,
        suite,
    )

    transmitted_ciphertext = kem_ciphertext

    transmitted_signatures = client_signatures

    if attack == "client_signature":

        transmitted_signatures = (
            client_signatures[0],
            corrupt_bytes(client_signatures[1]),
        )

    if attack == "kem_ciphertext":

        transmitted_ciphertext = corrupt_bytes(
            kem_ciphertext
        )

    # ------------------------------------------------
    # Gateway verifies ClientFinish
    # ------------------------------------------------

    gateway_transcript = canonical({
        "client_hello": transmitted_hello,
        "gateway_hello": gateway_hello,
        "kem_ciphertext": b64(
            transmitted_ciphertext
        ),
    })

    verify_peer_signature(
        gateway.expected_client,
        suite,
        "initiator",
        gateway_transcript,
        transmitted_signatures,
    )

    # ------------------------------------------------
    # Gateway derives session key
    # ------------------------------------------------

    gateway_kem_secret = decapsulate(
        kem_private,
        transmitted_ciphertext,
    )

    gateway_secrets = [gateway_kem_secret]

    if suite == "hybrid":

        received_client_x = (
            x25519.X25519PublicKey.from_public_bytes(
                unb64(
                    transmitted_hello[
                        "x25519_client"
                    ]
                )
            )
        )

        gateway_secrets.append(
            server_x_private.exchange(
                received_client_x
            )
        )

    client_key = derive_session(
        pack_secret(*client_secrets),
        client_transcript,
        suite,
    )

    gateway_key = derive_session(
        pack_secret(*gateway_secrets),
        gateway_transcript,
        suite,
    )

    # ------------------------------------------------
    # Message 4: GatewayFinish
    # ------------------------------------------------

    server_signatures = (
        gateway.identity.authenticate(
            b"responder|" + gateway_transcript,
            suite,
        )
    )

    confirmation_nonce = os.urandom(12)

    confirmation = AESGCM(
        gateway_key
    ).encrypt(
        confirmation_nonce,
        b"gateway-key-confirmation",
        gateway_transcript,
    )

    transmitted_server_signatures = (
        server_signatures
    )

    if attack == "server_signature":

        transmitted_server_signatures = (
            server_signatures[0],
            corrupt_bytes(server_signatures[1]),
        )

    if attack == "key_confirmation":

        confirmation = corrupt_bytes(
            confirmation
        )

    # ------------------------------------------------
    # Client verifies GatewayFinish
    # ------------------------------------------------

    verify_peer_signature(
        gateway.identity,
        suite,
        "responder",
        client_transcript,
        transmitted_server_signatures,
    )

    try:

        plaintext = AESGCM(
            client_key
        ).decrypt(
            confirmation_nonce,
            confirmation,
            client_transcript,
        )

    except Exception as exc:

        raise ValueError(
            "Gateway key confirmation failed"
        ) from exc

    if plaintext != b"gateway-key-confirmation":

        raise ValueError(
            "Invalid gateway confirmation"
        )

    # ------------------------------------------------
    # Commit successful exchange
    # ------------------------------------------------

    if client_key != gateway_key:

        raise ValueError(
            "Session-key disagreement"
        )

    gateway.used_client_nonces.add(
        nonce_id
    )

    return {
        "suite": suite,
        "success": True,
        "client_key": client_key,
        "gateway_key": gateway_key,
        "client_nonce": nonce_c,
        "client_transcript": client_transcript,
        "gateway_transcript": gateway_transcript,
        "messages": 4,
    }