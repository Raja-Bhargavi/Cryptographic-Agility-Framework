"""TCP client for dynamic cryptographic negotiation and execution."""

import base64
import hashlib
import hmac
import json
import socket
import secrets
from core.application_transport import choose_aead, validate_aeads, exchange_client, exchange_server

from core.provider_manager import get_provider
from core.wire_codec import encode_share, decode_share
from core.policy_engine import validate_policy
from core.session_binding import bind_session_key
from core.authentication import (
    load_psk,
    create_auth_tag,
    verify_auth_tag,
)

from core.provider_health import filter_runtime_capabilities


def encode_bytes(value):
    """Convert binary data into JSON-compatible Base64 text."""
    return base64.b64encode(value).decode("ascii")


def decode_bytes(value):
    """Convert Base64 text back into binary data."""
    return base64.b64decode(value, validate=True)


def send_message(file, message):
    """Send one JSON message followed by a newline."""
    data = json.dumps(message).encode("utf-8") + b"\n"
    file.write(data)
    file.flush()


def receive_message(file):
    """Receive one bounded JSON message."""

    max_message_size = 262144

    line = file.readline(max_message_size + 1)

    if not line:
        raise ConnectionError(
            "Server disconnected unexpectedly"
        )

    if len(line) > max_message_size:
        raise ValueError("Network message exceeds size limit")

    if not line.endswith(b"\n"):
        raise ValueError("Incomplete network message")

    message = json.loads(line.decode("utf-8"))

    if not isinstance(message, dict):
        raise ValueError("Expected a JSON object")

    return message


def compute_transcript_hash(*messages):
    """Calculate SHA-256 hash of the canonical message transcript."""

    transcript = json.dumps(
        messages,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(transcript).digest()


def prepare_client_operation(algorithm):
    """Prepare key material using the selected provider."""

    provider = get_provider(algorithm)

    client_share, private_state = provider.client_start()

    try:

        client_message = {
            "key_share": encode_share(client_share),
        }

        return client_message, (provider, private_state)

    except Exception:

        provider.cleanup(private_state)
        raise


def cleanup_client_state(algorithm, client_state):
    """Release provider-specific private-key resources."""

    if client_state is None:
        return

    provider, private_state = client_state

    provider.cleanup(private_state)


def complete_client_operation(
    algorithm,
    server_response,
    client_state,
):
    """Complete key establishment using the selected provider."""

    provider, private_state = client_state

    if server_response.get("algorithm") != algorithm:
        raise ValueError("Server response algorithm mismatch")

    server_share = decode_share(
        server_response["key_share"]
    )

    return provider.client_finish(
        server_share,
        private_state,
    )


def request_negotiation(host, port, capabilities, policy, *, application_data=None, aeads=("AES-256-GCM", "CHACHA20-POLY1305")):
    """Negotiate, execute the selected operation and confirm the key."""

    validate_policy(policy)

    capabilities = filter_runtime_capabilities(
        capabilities
    )
    if application_data is not None:
        aeads = validate_aeads(aeads)
        if not isinstance(application_data, bytes) or len(application_data) > 65536:
            raise ValueError("Application data must be bytes of at most 65536 bytes")
    psk = load_psk()

    client_nonce = secrets.token_bytes(32)

    request = {
        "client_capabilities": capabilities,
        "policy": policy,
        "client_nonce": encode_bytes(client_nonce),
    }

    if application_data is not None:
        request["application_aeads"] = aeads

    algorithm = None
    client_state = None

    try:
        with socket.create_connection(
            (host, port),
            timeout=5,
        ) as sock:

            sock.settimeout(10)

            with sock.makefile("rwb") as file:

                # 1. Send capabilities, policy and a fresh client nonce.
                send_message(file, request)

                # 2. Receive the server's authentication challenge.
                server_auth = receive_message(file)

                if server_auth["status"] != "AUTH_CHALLENGE":
                    return {
                        "status": "FAILED",
                        "reason": "Server authentication challenge was not received.",
                    }

                # 3. Build the authentication context.
                server_nonce = decode_bytes(server_auth["server_nonce"])

                if len(server_nonce) != 32:
                    return {
                        "status": "FAILED",
                        "reason": "Invalid server nonce length.",
                    }

                auth_context = {
                    "hello": request,
                    "server_nonce": server_auth["server_nonce"],
                }

                # 4. Verify that the server possesses the shared PSK.
                server_tag = decode_bytes(server_auth["server_auth_tag"])

                if not verify_auth_tag(
                    psk,
                    "server-authentication",
                    auth_context,
                    server_tag,
                ):
                    return {
                        "status": "FAILED",
                        "reason": "Server authentication failed.",
                    }

                # 5. Prove that the client possesses the shared PSK.
                client_tag = create_auth_tag(
                    psk,
                    "client-authentication",
                    auth_context,
                )

                send_message(
                    file,
                    {
                        "client_auth_tag": encode_bytes(client_tag),
                    },
                )

                # 6. Receive the actual negotiation decision.
                negotiation = receive_message(file)

                if negotiation["status"] != "SUCCESS":
                    return negotiation

                if application_data is not None:
                    selected_aead = negotiation.get("selected_aead")
                    if selected_aead != choose_aead(aeads, negotiation.get("server_aeads", [])) or selected_aead is None:
                        return {"status": "FAILED", "reason": "Invalid application encryption selection"}

                algorithm = negotiation["selected_algorithm"]
                if (
                    algorithm not in capabilities
                    or algorithm not in policy["allowed"]
                    or algorithm not in negotiation.get(
                        "server_capabilities", []
                    )
                ):
                    return {
                        "status": "FAILED",
                        "reason": (
                            "Server selected an algorithm "
                            "outside the permitted capabilities."
                        ),
                    }

                # 3. Prepare the selected cryptographic operation.
                client_message, client_state = prepare_client_operation(
                    algorithm
                )

                # 4. Send client public-key material.
                send_message(file, client_message)

                # 5. Receive the server's cryptographic response.
                server_response = receive_message(file)

                if server_response["status"] != "SUCCESS":
                    return {
                        **negotiation,
                        "execution": "FAILED",
                        "status": "FAILED",
                        "reason": (
                            "Server could not complete "
                            "cryptographic operation."
                        ),
                    }

                # 6. Derive the client's session key.
                session_key = complete_client_operation(
                    algorithm,
                    server_response,
                    client_state,
                )

                # Release retained provider resources.
                cleanup_client_state(
                    algorithm,
                    client_state,
                )

                client_state = None

                # 7. Calculate the complete exchange transcript hash.
                transcript_hash = compute_transcript_hash(
                    request,
                    negotiation,
                    client_message,
                    server_response,
                )

                session_key = bind_session_key(
                    session_key,
                    psk,
                    client_nonce,
                    server_nonce,
                    transcript_hash,
                )

                # 8. Generate transcript-bound key confirmation.
                nonce = decode_bytes(
                    server_response["confirmation_nonce"]
                )

                proof = hmac.new(
                    session_key,
                    b"client-finished:"
                    + nonce
                    + transcript_hash,
                    hashlib.sha256,
                ).digest()

                send_message(
                    file,
                    {"proof": encode_bytes(proof)},
                )

                # 9. Receive the server's confirmation result.
                confirmation = receive_message(file)

                if confirmation.get("status") != "SUCCESS":
                    return {
                        **negotiation,
                        "execution": "SUCCESS",
                        "key_confirmation": "FAILED",
                        "status": "FAILED",
                        "reason": "Server key confirmation failed.",
                    }

                try:
                    received_server_proof = decode_bytes(
                        confirmation["server_proof"]
                    )
                except (KeyError, ValueError):
                    return {
                        **negotiation,
                        "execution": "SUCCESS",
                        "key_confirmation": "FAILED",
                        "status": "FAILED",
                        "reason": "Invalid server key confirmation proof.",
                    }

                expected_server_proof = hmac.new(
                    session_key,
                    b"server-finished:"
                    + nonce
                    + transcript_hash
                    + proof,
                    hashlib.sha256,
                ).digest()


                server_confirmed = hmac.compare_digest(
                    expected_server_proof,
                    received_server_proof,
                )

                if not server_confirmed:
                    return {
                        **negotiation,
                        "execution": "SUCCESS",
                        "key_confirmation": "FAILED",
                        "status": "FAILED",
                        "reason": "Server key confirmation failed.",
                    }

                # Client has verified the server's proof.
                # Now acknowledge this verification to the server.
                client_ack = hmac.new(
                    session_key,
                    b"client-ack:"
                    + nonce
                    + transcript_hash
                    + received_server_proof,
                    hashlib.sha256,
                ).digest()

                send_message(
                    file,
                    {"client_ack": encode_bytes(client_ack)},
                )

                # Wait for the server's final acknowledgement result.
                final_confirmation = receive_message(file)

                final_status = final_confirmation.get("status")

                if final_status != "SUCCESS":
                    return {
                        **negotiation,
                        "execution": "SUCCESS",
                        "key_confirmation": "FAILED",
                        "status": "FAILED",
                        "reason": "Server rejected client acknowledgement.",
                    }

                expected_final_proof = hmac.new(
                    session_key,
                    b"server-ack:"
                    + nonce
                    + transcript_hash
                    + client_ack,
                    hashlib.sha256,
                ).digest()

                try:

                    final_proof = decode_bytes(
                        final_confirmation["final_proof"]
                    )

                    verified = hmac.compare_digest(
                        expected_final_proof,
                        final_proof,
                    )

                except (KeyError, ValueError, TypeError):

                    verified = False

                if not verified:

                    return {
                        **negotiation,
                        "status": "FAILED",
                        "execution": "SUCCESS",
                        "key_confirmation": "FAILED",
                        "reason": (
                            "Final server authentication failed."
                        ),
                    }

                application_result = {}
                if application_data is not None:
                    application_result = exchange_client(file, send_message, receive_message, session_key, transcript_hash, selected_aead, application_data)

                return {
                    **negotiation,
                    "execution": "SUCCESS",
                    "key_confirmation": "SUCCESS",
                    "status": "SUCCESS",
                    "key_length": len(session_key),
                    "algorithm": algorithm,
                    **application_result,
                }


    finally:
        # Clean up retained private-key state if execution did not
        # reach the provider's client_finish operation.
        cleanup_client_state(algorithm, client_state)
