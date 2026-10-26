import pytest
from pqc_iomt.phase11 import bootstrap_ci,diagnostic,real_protocol_conformance

def test_bootstrap_identical():
    assert bootstrap_ci([3]*10,iterations=100)==(3,3)

def test_bootstrap_direction():
    lo,hi=bootstrap_ci([-2,-3,-4,-5],iterations=100)
    assert hi<0

def test_request_accounting():
    rows=[dict(mode='full',latency_ms='15',queue_ms=5,crypto_ms=4,network_ms=6),
          dict(mode='reject',latency_ms='',queue_ms=0,crypto_ms=0,network_ms=0)]
    x=diagnostic(rows)
    assert x['full']['completed']==1 and x['reject']['completed']==0

def test_latency_mismatch_detected():
    with pytest.raises(AssertionError):
        diagnostic([dict(mode='full',latency_ms='15',queue_ms=1,crypto_ms=1,network_ms=1)])

def test_protocol_real_crypto_pqc():
    assert all(x['match'] for x in real_protocol_conformance('pqc').values())

def test_protocol_real_crypto_hybrid():
    assert all(x['match'] for x in real_protocol_conformance('hybrid').values())
