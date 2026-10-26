
import copy

import pytest

from pqc_iomt.phase16 import ReliableSession


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_normal_renewal(suite):

    m = ReliableSession(suite)

    old_key = m.client.key

    assert m.renew()

    assert m.synchronized()
    assert m.client.counter == 1
    assert m.server.counter == 1
    assert m.client.key != old_key


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_lost_server_response(suite):

    m = ReliableSession(suite)

    result = m.renew_with_loss(
        response_losses=1,
        max_retries=2,
    )

    assert result == "renewed"
    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_lost_acknowledgment(suite):

    m = ReliableSession(suite)

    result = m.renew_with_loss(
        ack_losses=1,
        max_retries=2,
    )

    assert result == "renewed"
    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_lost_confirmation(suite):

    m = ReliableSession(suite)

    result = m.renew_with_loss(
        confirmation_losses=1,
        max_retries=2,
    )

    assert result == "renewed"
    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_duplicate_request_returns_same_response(suite):

    m = ReliableSession(suite)

    request = m.client_request()

    response1 = m.server_response(request)
    response2 = m.server_response(request)

    assert response1 == response2

    ack = m.client_acknowledgment(response1)

    confirmation = m.server_commit(ack)

    m.client_commit(confirmation)

    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_duplicate_ack_returns_same_confirmation(suite):

    m = ReliableSession(suite)

    request = m.client_request()
    response = m.server_response(request)
    ack = m.client_acknowledgment(response)

    confirmation1 = m.server_commit(ack)
    confirmation2 = m.server_commit(ack)

    assert confirmation1 == confirmation2

    m.client_commit(confirmation1)

    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_modified_ack_rejected(suite):

    m = ReliableSession(suite)

    request = m.client_request()
    response = m.server_response(request)
    ack = m.client_acknowledgment(response)

    modified = copy.deepcopy(ack)
    modified["proof"] = "00" * 48

    original_key = m.server.key
    original_counter = m.server.counter

    with pytest.raises(ValueError):
        m.server_commit(modified)

    assert m.server.key == original_key
    assert m.server.counter == original_counter

    # The original acknowledgment can still complete.
    confirmation = m.server_commit(ack)
    m.client_commit(confirmation)

    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_retry_exhaustion_requires_fresh_authentication(suite):

    m = ReliableSession(suite)

    previous_sid = m.client.sid
    previous_key = m.client.key

    result = m.renew_with_loss(
        ack_losses=3,
        max_retries=2,
    )

    assert result == "fresh_recovery"

    assert m.client.sid != previous_sid
    assert m.client.key != previous_key
    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_recovery_after_server_commit(suite):

    m = ReliableSession(suite)

    previous_sid = m.client.sid

    result = m.renew_with_loss(
        confirmation_losses=3,
        max_retries=2,
    )

    assert result == "fresh_recovery"

    assert m.client.sid != previous_sid
    assert m.synchronized()


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_replayed_request_rejected(suite):

    m = ReliableSession(suite)

    request = m.client_request()
    response = m.server_response(request)
    ack = m.client_acknowledgment(response)
    confirmation = m.server_commit(ack)

    m.client_commit(confirmation)

    with pytest.raises(ValueError):
        m.server_response(request)


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_old_request_rejected_after_recovery(suite):

    m = ReliableSession(suite)

    old_request = m.client_request()

    m.fresh_authentication()

    with pytest.raises(ValueError):
        m.server_response(old_request)


@pytest.mark.parametrize("suite", ["pqc", "hybrid"])
def test_mismatch_detected_during_pending_commit(suite):

    m = ReliableSession(suite)

    request = m.client_request()
    response = m.server_response(request)
    ack = m.client_acknowledgment(response)

    m.server_commit(ack)

    # The server has committed, but the client is pending.
    assert not m.synchronized()

    # Recovery completes after receiving confirmation.
    confirmation = m.server_commit(ack)

    m.client_commit(confirmation)

    assert m.synchronized()
