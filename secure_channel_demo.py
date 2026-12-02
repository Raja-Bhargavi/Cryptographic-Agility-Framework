"""Demonstrate authenticated application encryption."""

import json
import secrets

from core.secure_channel import (
    SecureChannel,
    SecureChannelError,
)


def main():

    print("=" * 60)

    print("SECURE APPLICATION COMMUNICATION DEMO")

    print("=" * 60)

    print("1. AES-256-GCM")

    print("2. ChaCha20-Poly1305")

    choice = input(
        "Select encryption algorithm: "
    ).strip()

    algorithms = {
        "1": "AES-256-GCM",
        "2": "CHACHA20-POLY1305",
    }

    if choice not in algorithms:

        print("Invalid selection")

        return

    algorithm = algorithms[choice]

    # Simulated handshake outputs.
    # Actual TCP handshake integration comes next.

    session_key = secrets.token_bytes(32)

    transcript_hash = secrets.token_bytes(32)

    client = SecureChannel(
        session_key,
        transcript_hash,
        role="client",
        algorithm=algorithm,
    )

    server = SecureChannel(
        session_key,
        transcript_hash,
        role="server",
        algorithm=algorithm,
    )

    order = {
        "order_id": 101,
        "product": "Laptop",
        "amount": 45000,
        "currency": "INR",
    }

    plaintext = json.dumps(order).encode()

    print("\nEncryption algorithm:", algorithm)

    print("\nOriginal application message:")

    print(json.dumps(order, indent=2))

    encrypted = client.encrypt(plaintext)

    print("\nEncrypted record:")

    print(json.dumps(encrypted, indent=2))

    recovered = server.decrypt(encrypted)

    print("\nDecrypted server message:")

    print(json.dumps(
        json.loads(recovered),
        indent=2,
    ))

    response = {
        "status": "SUCCESS",
        "order_id": 101,
        "message": "Order confirmed",
    }

    encrypted_response = server.encrypt(
        json.dumps(response).encode()
    )

    print("\nEncrypted server response:")

    print(json.dumps(
        encrypted_response,
        indent=2,
    ))

    print("\nClient received:")

    print(json.dumps(
        json.loads(
            client.decrypt(encrypted_response)
        ),
        indent=2,
    ))

    print("\nSimulating replay of previous order...")

    try:

        server.decrypt(encrypted)

    except SecureChannelError:

        print("SECURITY EVENT: RECORD REJECTED")

        print("Replay rejected; channel closed.")

    client.close()

    server.close()


if __name__ == "__main__":

    main()
