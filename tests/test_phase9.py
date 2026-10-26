import json
from pqc_iomt.phase9 import protocol_attack_checks,sweep

def test_protocol_pqc():
 r=protocol_attack_checks('pqc')
 assert r['replayed_nonce_rejected'] and r['exposed_live_secret_can_generate_valid_client_mac']
 assert r['fresh_authenticated_kem_rekey_established_independent_secret']

def test_protocol_hybrid():
 r=protocol_attack_checks('hybrid')
 assert r['old_client_proof_invalid_after_fresh_rekey']

def test_sensitivity_sweep(tmp_path):
 rows=sweep(output=str(tmp_path),devices=(3,),repeats=2,sessions=5,
    sensitivities=(0,1),false_alert_rates=(0,.1),protocol=False)
 assert len(rows)==32
 assert (tmp_path/'summary.csv').exists()
 assert json.loads((tmp_path/'protocol_checks.json').read_text())['skipped']
