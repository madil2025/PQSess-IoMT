"""
Phase 13: Session-Key Compromise and Recovery Tests

Tests the existing PQSess authentication implementation.

Security scenarios:
1. Exposure of the current chain key
2. Derivation of subsequent renewal keys
3. Independent fresh authentication
4. Old-key rejection after fresh authentication
5. Replay protection
6. Revocation enforcement
7. State consistency after authentication failure

Research prototype only.
These executable tests do not constitute formal security proofs.
"""

import os
import hmac
import copy
import pytest

from pqc_iomt import phase4
from pqc_iomt.phase4 import SessionManager


SUITES = ["pqc", "hybrid"]


@pytest.mark.parametrize("suite", SUITES)
def test_exposed_chain_key_derives_next_key(suite, monkeypatch):
    """
    S13-1:
    Verify that exposure of the current chain key
    permits derivation of the next renewal chain key
    when the renewal transcript is known.
    """

    manager = SessionManager(suite=suite)

    manager.full(now=1000)

    compromised_key = bytes(
        manager.state["client_secret"]
    )

    original_derive = phase4.derive

    renewal_transcripts = []

    def observe_derive(secret, salt, label):

        if label == b"chain-next":
            renewal_transcripts.append(bytes(salt))

        return original_derive(
            secret,
            salt,
            label
        )

    monkeypatch.setattr(
        phase4,
        "derive",
        observe_derive
    )

    result = manager.renew(now=1001)

    assert result["mode"] == "renew"

    assert len(renewal_transcripts) == 2

    assert (
        renewal_transcripts[0]
        == renewal_transcripts[1]
    )

    transcript_hash = renewal_transcripts[0]

    attacker_derived_key = original_derive(
        compromised_key,
        transcript_hash,
        b"chain-next"
    )

    actual_new_key = manager.state[
        "client_secret"
    ]

    assert hmac.compare_digest(
        attacker_derived_key,
        actual_new_key
    )


@pytest.mark.parametrize("suite", SUITES)
def test_fresh_authentication_replaces_compromised_key(suite):
    """
    S13-2:
    Verify that a fresh handshake establishes a
    different session identifier and chain key.
    """

    manager = SessionManager(suite=suite)

    manager.full(now=1000)

    old_key = bytes(
        manager.state["client_secret"]
    )

    old_session_id = manager.state["sid"]

    result = manager.full(now=1001)

    new_key = manager.state["client_secret"]

    new_session_id = manager.state["sid"]

    assert result["mode"] == "full"

    assert new_session_id != old_session_id

    assert new_key != old_key

    assert (
        manager.state["client_secret"]
        == manager.state["server_secret"]
    )

    assert manager.state["counter"] == 0


@pytest.mark.parametrize("suite", SUITES)
def test_old_key_cannot_generate_new_session_proof(suite):
    """
    S13-3:
    Verify that a proof generated with an old
    compromised chain key does not match a proof
    generated using the fresh session chain key.
    """

    manager = SessionManager(suite=suite)

    manager.full(now=1000)

    compromised_key = bytes(
        manager.state["client_secret"]
    )

    manager.full(now=1001)

    fresh_key = bytes(
        manager.state["server_secret"]
    )

    challenge = os.urandom(32)

    old_proof = phase4.mac(
        compromised_key,
        b"client",
        challenge
    )

    expected_proof = phase4.mac(
        fresh_key,
        b"client",
        challenge
    )

    assert not hmac.compare_digest(
        old_proof,
        expected_proof
    )


@pytest.mark.parametrize("suite", SUITES)
def test_replayed_renewal_is_rejected(suite):
    """
    S13-4:
    Verify that a previously accepted client
    renewal nonce cannot be reused.
    """

    manager = SessionManager(suite=suite)

    manager.full(now=1000)

    nonce = os.urandom(32)

    manager.renew(
        now=1001,
        client_nonce=nonce
    )

    previous_counter = manager.state["counter"]

    previous_key = bytes(
        manager.state["client_secret"]
    )

    with pytest.raises(
        ValueError,
        match="replay"
    ):

        manager.renew(
            now=1002,
            client_nonce=nonce
        )

    assert (
        manager.state["counter"]
        == previous_counter
    )

    assert (
        manager.state["client_secret"]
        == previous_key
    )


@pytest.mark.parametrize("suite", SUITES)
def test_revoked_session_cannot_renew(suite):
    """
    S13-5:
    Verify that a revoked session cannot complete
    ordinary authentication renewal.
    """

    manager = SessionManager(suite=suite)

    manager.full(now=1000)

    previous_state = copy.deepcopy(
        manager.state
    )

    manager.revoke()

    with pytest.raises(
        ValueError,
        match="revoked"
    ):

        manager.renew(now=1001)

    assert manager.state == previous_state


@pytest.mark.parametrize("suite", SUITES)
@pytest.mark.parametrize(
    "failure",
    [
        "client_proof",
        "server_proof"
    ]
)
def test_failed_renewal_preserves_state(suite, failure):
    """
    S13-6:
    Verify that failed authentication does not
    change the committed session state.
    """

    manager = SessionManager(suite=suite)

    manager.full(now=1000)

    previous_state = copy.deepcopy(
        manager.state
    )

    if failure == "client_proof":

        with pytest.raises(
            ValueError,
            match="client proof"
        ):

            manager.renew(
                now=1001,
                alter_client_proof=True
            )

    else:

        with pytest.raises(
            ValueError,
            match="server proof"
        ):

            manager.renew(
                now=1001,
                alter_server_proof=True
            )

    assert manager.state == previous_state