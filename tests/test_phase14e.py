"""
Phase 14E: Authenticated Client-Gateway Tests

Tests:
1. Valid PQC and hybrid exchanges
2. Session-key agreement
3. Invalid client identity
4. Modified client signature
5. Modified KEM ciphertext
6. Modified gateway message
7. Modified gateway signature
8. Modified key confirmation
9. Authentication replay
10. Unauthorized client impersonation
11. Fresh-session independence
"""

import os

import pytest

from pqc_iomt.phase2 import Identity

from pqc_iomt.phase14e import (
    Gateway,
    run_authenticated_exchange,
)


SUITES = ["pqc", "hybrid"]

ATTACKS = [
    "client_identity",
    "client_signature",
    "kem_ciphertext",
    "server_hello",
    "server_signature",
    "key_confirmation",
]


@pytest.fixture(params=SUITES)
def protocol(request):

    client = Identity(
        "wearable-A",
        True,
    )

    gateway_identity = Identity(
        "gateway-B",
        True,
    )

    gateway = Gateway(
        gateway_identity,
        client,
    )

    return (
        request.param,
        client,
        gateway,
    )


def test_successful_authentication(protocol):

    suite, client, gateway = protocol

    result = run_authenticated_exchange(
        client,
        gateway,
        suite=suite,
    )

    assert result["success"] is True

    assert result["client_key"] == (
        result["gateway_key"]
    )

    assert len(result["client_key"]) == 32

    assert result["messages"] == 4


@pytest.mark.parametrize(
    "attack",
    ATTACKS,
)
def test_modified_authentication_rejected(
    protocol,
    attack,
):

    suite, client, gateway = protocol

    with pytest.raises(ValueError):

        run_authenticated_exchange(
            client,
            gateway,
            suite=suite,
            attack=attack,
        )


def test_replayed_handshake_rejected(protocol):

    suite, client, gateway = protocol

    nonce = os.urandom(32)

    result = run_authenticated_exchange(
        client,
        gateway,
        suite=suite,
        client_nonce=nonce,
    )

    assert result["success"] is True

    with pytest.raises(
        ValueError,
        match="Replayed authentication",
    ):

        run_authenticated_exchange(
            client,
            gateway,
            suite=suite,
            client_nonce=nonce,
        )


def test_unauthorized_client_rejected(protocol):

    suite, legitimate_client, gateway = protocol

    impostor = Identity(
        legitimate_client.name,
        True,
    )

    with pytest.raises(ValueError):

        run_authenticated_exchange(
            impostor,
            gateway,
            suite=suite,
        )


def test_fresh_authentication_changes_key(protocol):

    suite, client, gateway = protocol

    first = run_authenticated_exchange(
        client,
        gateway,
        suite=suite,
    )

    second = run_authenticated_exchange(
        client,
        gateway,
        suite=suite,
    )

    assert first["success"] is True

    assert second["success"] is True

    assert (
        first["client_key"]
        != second["client_key"]
    )

    assert (
        first["client_transcript"]
        != second["client_transcript"]
    )