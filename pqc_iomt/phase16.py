
"""
Phase 16: Reliable Session Renewal and Recovery

Independent client and server session states.

Tests:
- Normal authenticated renewal
- Lost server response
- Lost client acknowledgment
- Lost final confirmation
- Duplicate message handling
- Modified authentication proofs
- Interrupted key updates
- Fresh recovery after retry exhaustion
- Replay rejection after recovery

Uses the existing PQSess cryptographic implementation
for initial and fresh full authentication.

This is an in-process fault-injection experiment.
It is not a deployed network protocol or a formal proof.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from dataclasses import dataclass, field

from .phase4 import SessionManager, derive, mac, enc


@dataclass
class Endpoint:
    sid: str
    key: bytes
    counter: int = 0
    pending: dict | None = None


class ReliableSession:

    def __init__(self, suite="pqc"):

        if suite not in ("pqc", "hybrid"):
            raise ValueError("Unsupported suite")

        self.suite = suite

        self.client = None
        self.server = None

        self.last_server_commit = None

        self.fresh_authentication()


    def fresh_authentication(self):

        manager = SessionManager(suite=self.suite)

        manager.full(now=1000)

        state = manager.state

        sid = state["sid"]
        key = state["client_secret"]

        self.client = Endpoint(
            sid=sid,
            key=key,
        )

        self.server = Endpoint(
            sid=sid,
            key=state["server_secret"],
        )

        self.last_server_commit = None

        return sid


    def synchronized(self):

        return (
            self.client.sid == self.server.sid
            and self.client.key == self.server.key
            and self.client.counter == self.server.counter
            and self.client.pending is None
            and self.server.pending is None
        )


    def client_request(self, nonce=None):

        c = self.client

        if c.pending is not None:
            raise ValueError("Renewal already pending")

        nonce = os.urandom(32) if nonce is None else nonce

        if len(nonce) != 32:
            raise ValueError("Invalid client nonce")

        message = {
            "sid": c.sid,
            "counter": c.counter + 1,
            "nonce_c": nonce.hex(),
            "suite": self.suite,
        }

        proof = mac(
            c.key,
            b"client",
            enc(message),
        )

        request = {
            "message": message,
            "proof": proof.hex(),
        }

        c.pending = {
            "request": request,
        }

        return request


    def server_response(self, request):

        s = self.server

        # Retransmission of an identical pending request.
        if s.pending is not None:

            if request == s.pending["request"]:
                return s.pending["response"]

            raise ValueError(
                "Different request while renewal is pending"
            )

        message = request["message"]

        if message["sid"] != s.sid:
            raise ValueError("Session identifier mismatch")

        if message["suite"] != self.suite:
            raise ValueError("Cryptographic suite mismatch")

        if message["counter"] != s.counter + 1:
            raise ValueError("Invalid renewal counter")

        expected = mac(
            s.key,
            b"client",
            enc(message),
        )

        received = bytes.fromhex(request["proof"])

        if not hmac.compare_digest(expected, received):
            raise ValueError("Client authentication failed")

        response_message = {
            "sid": s.sid,
            "counter": message["counter"],
            "nonce_c": message["nonce_c"],
            "nonce_s": os.urandom(32).hex(),
        }

        transcript = hashlib.sha384(
            enc(request) + enc(response_message)
        ).digest()

        next_key = derive(
            s.key,
            transcript,
            b"chain-next",
        )

        proof = mac(
            next_key,
            b"server",
            transcript,
        )

        response = {
            "message": response_message,
            "proof": proof.hex(),
        }

        s.pending = {
            "request": request,
            "response": response,
            "transcript": transcript,
            "next_key": next_key,
        }

        return response


    def client_acknowledgment(self, response):

        c = self.client

        if c.pending is None:
            raise ValueError("No pending client renewal")

        # Return the same acknowledgment for a
        # retransmitted server response.
        if "response" in c.pending:

            if response != c.pending["response"]:
                raise ValueError("Conflicting server response")

            return c.pending["ack"]

        request = c.pending["request"]
        request_message = request["message"]
        response_message = response["message"]

        if response_message["sid"] != c.sid:
            raise ValueError("Session mismatch")

        if response_message["counter"] != c.counter + 1:
            raise ValueError("Counter mismatch")

        if (
            response_message["nonce_c"]
            != request_message["nonce_c"]
        ):
            raise ValueError("Client nonce mismatch")

        transcript = hashlib.sha384(
            enc(request) + enc(response_message)
        ).digest()

        next_key = derive(
            c.key,
            transcript,
            b"chain-next",
        )

        expected = mac(
            next_key,
            b"server",
            transcript,
        )

        received = bytes.fromhex(response["proof"])

        if not hmac.compare_digest(expected, received):
            raise ValueError("Server authentication failed")

        ack = {
            "sid": c.sid,
            "counter": c.counter + 1,
            "proof": mac(
                next_key,
                b"ack",
                transcript,
            ).hex(),
        }

        c.pending.update({
            "response": response,
            "transcript": transcript,
            "next_key": next_key,
            "ack": ack,
        })

        return ack


    def server_commit(self, ack):

        s = self.server

        # An acknowledgment may be retransmitted
        # if the final confirmation was lost.
        if s.pending is None:

            previous = self.last_server_commit

            if (
                previous is not None
                and ack == previous["ack"]
            ):
                return previous["confirmation"]

            raise ValueError(
                "No matching pending renewal"
            )

        pending = s.pending

        if ack["sid"] != s.sid:
            raise ValueError("Session mismatch")

        if ack["counter"] != s.counter + 1:
            raise ValueError("Counter mismatch")

        expected = mac(
            pending["next_key"],
            b"ack",
            pending["transcript"],
        )

        received = bytes.fromhex(ack["proof"])

        if not hmac.compare_digest(expected, received):
            raise ValueError("Acknowledgment invalid")

        next_key = pending["next_key"]
        transcript = pending["transcript"]

        confirmation = {
            "sid": s.sid,
            "counter": s.counter + 1,
            "proof": mac(
                next_key,
                b"confirm",
                transcript,
            ).hex(),
        }

        # Server commits only after verifying the ACK.
        s.key = next_key
        s.counter += 1
        s.pending = None

        self.last_server_commit = {
            "ack": ack,
            "confirmation": confirmation,
        }

        return confirmation


    def client_commit(self, confirmation):

        c = self.client

        if c.pending is None:
            raise ValueError("No pending client renewal")

        pending = c.pending

        if "next_key" not in pending:
            raise ValueError("Server response not verified")

        if confirmation["sid"] != c.sid:
            raise ValueError("Session mismatch")

        if confirmation["counter"] != c.counter + 1:
            raise ValueError("Counter mismatch")

        expected = mac(
            pending["next_key"],
            b"confirm",
            pending["transcript"],
        )

        received = bytes.fromhex(confirmation["proof"])

        if not hmac.compare_digest(expected, received):
            raise ValueError("Final confirmation invalid")

        c.key = pending["next_key"]
        c.counter += 1
        c.pending = None

        return True


    def renew(self):

        request = self.client_request()

        response = self.server_response(request)

        ack = self.client_acknowledgment(response)

        confirmation = self.server_commit(ack)

        self.client_commit(confirmation)

        if not self.synchronized():
            raise AssertionError("Session states differ")

        return True


    def renew_with_loss(
        self,
        response_losses=0,
        ack_losses=0,
        confirmation_losses=0,
        max_retries=2,
    ):
        """
        Simulate message loss during one renewal.

        Loss counts indicate how many delivery attempts
        are dropped before the message is delivered.

        If a message cannot be delivered within the retry
        limit, perform fresh authenticated recovery.
        """

        losses = (
            response_losses,
            ack_losses,
            confirmation_losses,
        )

        if any(x < 0 for x in losses):
            raise ValueError("Negative loss count")

        if max_retries < 0:
            raise ValueError("Invalid retry limit")

        request = self.client_request()

        response = None

        for attempt in range(max_retries + 1):

            candidate = self.server_response(request)

            if attempt < response_losses:
                continue

            response = candidate
            break

        if response is None:
            self.fresh_authentication()
            return "fresh_recovery"

        ack = self.client_acknowledgment(response)

        confirmation = None

        for attempt in range(max_retries + 1):

            if attempt < ack_losses:
                continue

            confirmation = self.server_commit(ack)
            break

        if confirmation is None:
            self.fresh_authentication()
            return "fresh_recovery"

        for attempt in range(max_retries + 1):

            if attempt < confirmation_losses:

                # Client resends the authenticated ACK
                # to request the cached confirmation.
                confirmation = self.server_commit(ack)
                continue

            self.client_commit(confirmation)
            break

        else:
            self.fresh_authentication()
            return "fresh_recovery"

        if not self.synchronized():
            raise AssertionError("Session states differ")

        return "renewed"
