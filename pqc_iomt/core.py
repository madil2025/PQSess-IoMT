"""Experimental PQC IoMT protocol, using OpenSSL 3.5 ML-KEM and ML-DSA.

Research prototype only. Not production-hardened or formally verified.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def run(*args: str) -> None:
    p = subprocess.run(['openssl', *map(str,args)], capture_output=True, text=True)
    if p.returncode:
        raise ValueError(f'OpenSSL operation failed: {p.stderr.strip()}')


def generate_keypair(algorithm: str) -> tuple[bytes, bytes]:
    with tempfile.TemporaryDirectory() as td:
        private, public = Path(td)/'private.pem', Path(td)/'public.pem'
        run('genpkey', '-algorithm', algorithm, '-out', private)
        run('pkey', '-in', private, '-pubout', '-out', public)
        return private.read_bytes(), public.read_bytes()


def sign(private: bytes, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root/'key').write_bytes(private)
        (root/'msg').write_bytes(message)
        run('pkeyutl','-sign','-rawin','-inkey',root/'key','-in',root/'msg','-out',root/'sig')
        return (root/'sig').read_bytes()


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        for name,data in [('key',public),('msg',message),('sig',signature)]:
            (root/name).write_bytes(data)
        p=subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',str(root/'key'),'-in',str(root/'msg'),'-sigfile',str(root/'sig')],capture_output=True)
        return p.returncode == 0


def encapsulate(public: bytes) -> tuple[bytes, bytes]:
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        (root/'key').write_bytes(public)
        run('pkeyutl','-encap','-pubin','-inkey',root/'key','-out',root/'ct','-secret',root/'ss')
        return (root/'ct').read_bytes(), (root/'ss').read_bytes()


def decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        (root/'key').write_bytes(private)
        (root/'ct').write_bytes(ciphertext)
        run('pkeyutl','-decap','-inkey',root/'key','-in',root/'ct','-secret',root/'ss')
        return (root/'ss').read_bytes()


def derive(secret: bytes, transcript: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA384(),length=32,salt=hashlib.sha384(transcript).digest(),info=b'PQC-IOMT-v1 session encryption').derive(secret)


@dataclass
class Device:
    device_id: str
    sig_private: bytes
    sig_public: bytes
    kem_private: bytes
    kem_public: bytes
    used_challenges: set[str] = field(default_factory=set)
    @classmethod
    def create(cls, device_id: str):
        sk,pk=generate_keypair('ML-DSA-65')
        kk,kp=generate_keypair('ML-KEM-768')
        return cls(device_id,sk,pk,kk,kp)


class AuthServer:
    def __init__(self, epoch_seconds: int = 60):
        self.sign_private,self.sign_public=generate_keypair('ML-DSA-65')
        self.registry: dict[str,dict] = {}
        self.revoked: set[str] = set()
        self.epoch_seconds=epoch_seconds

    def register(self, device: Device):
        if device.device_id in self.registry:
            raise ValueError('Duplicate device ID')
        self.registry[device.device_id]={'sig_public':device.sig_public,'kem_public':device.kem_public}

    def epoch(self, now: float | None = None) -> int:
        return int(time.time() if now is None else now)//self.epoch_seconds

    def credential(self, device_id: str, now: float | None = None) -> dict:
        if device_id not in self.registry or device_id in self.revoked:
            raise ValueError('Unknown or revoked device')
        epoch=self.epoch(now)
        entry=self.registry[device_id]
        body={'protocol':'PQC-IOMT-v1','device_id':device_id,'epoch':epoch,
              'sig_public':b64(entry['sig_public']),'kem_public':b64(entry['kem_public'])}
        return {'body':body,'signature':b64(sign(self.sign_private,canonical(body)))}

    def validate(self, credential: dict, now: float | None = None) -> dict:
        body=credential['body']
        device_id=body['device_id']
        if device_id in self.revoked or device_id not in self.registry:
            raise ValueError('Revoked or unknown device')
        if body['protocol']!='PQC-IOMT-v1' or body['epoch']!=self.epoch(now):
            raise ValueError('Expired credential')
        if not verify(self.sign_public,canonical(body),unb64(credential['signature'])):
            raise ValueError('Invalid server signature')
        entry=self.registry[device_id]
        if unb64(body['sig_public'])!=entry['sig_public'] or unb64(body['kem_public'])!=entry['kem_public']:
            raise ValueError('Credential does not match registry')
        return body


def handshake(initiator: Device, responder: Device, server: AuthServer, now: float | None = None):
    """Authenticated one-way KEM to responder with signed challenge and key confirmation.

    Demonstrates authentication and confidentiality, but NOT forward secrecy
    against later compromise of the responder's long-term ML-KEM secret key.
    """
    ci=server.credential(initiator.device_id,now)
    cr=server.credential(responder.device_id,now)
    server.validate(ci,now)
    server.validate(cr,now)
    nonce_i=os.urandom(32)
    nonce_r=os.urandom(32)
    ct,ss_i=encapsulate(unb64(cr['body']['kem_public']))
    transcript={'protocol':'PQC-IOMT-v1','initiator':initiator.device_id,
                'responder':responder.device_id,'epoch':ci['body']['epoch'],
                'nonce_i':b64(nonce_i),'nonce_r':b64(nonce_r),'kem_ciphertext':b64(ct),
                'initiator_cert_digest':hashlib.sha384(canonical(ci)).hexdigest(),
                'responder_cert_digest':hashlib.sha384(canonical(cr)).hexdigest()}
    payload=canonical(transcript)
    signature_i=sign(initiator.sig_private,payload)
    if not verify(unb64(ci['body']['sig_public']),payload,signature_i):
        raise ValueError('Initiator authentication failed')
    if transcript['nonce_i'] in responder.used_challenges:
        raise ValueError('Replay detected')
    ss_r=decapsulate(responder.kem_private,ct)
    key_i=derive(ss_i,payload)
    key_r=derive(ss_r,payload)
    signature_r=sign(responder.sig_private,payload+b'|responder-confirm')
    if not verify(unb64(cr['body']['sig_public']),payload+b'|responder-confirm',signature_r):
        raise ValueError('Responder authentication failed')
    # Key confirmation uses AEAD authentication tags under the derived key.
    nonce=os.urandom(12)
    proof=AESGCM(key_r).encrypt(nonce,b'confirmed',payload)
    if AESGCM(key_i).decrypt(nonce,proof,payload)!=b'confirmed':
        raise ValueError('Key confirmation failed')
    responder.used_challenges.add(transcript['nonce_i'])
    return {'session_key':key_i,'transcript':transcript,'initiator_signature':signature_i,
            'responder_signature':signature_r,'handshake_bytes':len(payload)+len(signature_i)+len(signature_r)+len(proof)+len(nonce)}


def encrypt_message(key: bytes, plaintext: bytes, sequence: int, session_id: bytes) -> dict:
    nonce=os.urandom(12)
    aad=session_id+sequence.to_bytes(8,'big')
    return {'sequence':sequence,'nonce':b64(nonce),'ciphertext':b64(AESGCM(key).encrypt(nonce,plaintext,aad))}


def decrypt_message(key: bytes, packet: dict, session_id: bytes, seen: set[int]) -> bytes:
    sequence=packet['sequence']
    if sequence in seen:
        raise ValueError('Replay detected')
    aad=session_id+sequence.to_bytes(8,'big')
    plaintext=AESGCM(key).decrypt(unb64(packet['nonce']),unb64(packet['ciphertext']),aad)
    seen.add(sequence)
    return plaintext
