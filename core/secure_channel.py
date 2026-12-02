"""Authenticated application record encryption."""

import base64
import json

from cryptography.exceptions import InvalidTag

from core.key_derivation import derive_traffic_keys

from providers.symmetric_provider import (
    SymmetricProvider,
)


class SecureChannelError(Exception):

    pass


class SecureChannel:

    MAX_PLAINTEXT_SIZE = 65536

    MAX_RECORDS = 2 ** 20

    def __init__(
        self,
        session_key,
        transcript_hash,
        role,
        algorithm="AES-256-GCM",
    ):

        if role not in ("client", "server"):

            raise ValueError(
                "Role must be client or server"
            )

        self.role = role

        self.algorithm = algorithm

        keys = derive_traffic_keys(
            session_key,
            transcript_hash,
            algorithm,
        )

        if role == "client":

            send_key = keys.client_to_server_key

            receive_key = keys.server_to_client_key

            self._send_prefix = (
                keys.client_nonce_prefix
            )

            self._receive_prefix = (
                keys.server_nonce_prefix
            )

            self._send_direction = "C2S"

            self._receive_direction = "S2C"

        else:

            send_key = keys.server_to_client_key

            receive_key = keys.client_to_server_key

            self._send_prefix = (
                keys.server_nonce_prefix
            )

            self._receive_prefix = (
                keys.client_nonce_prefix
            )

            self._send_direction = "S2C"

            self._receive_direction = "C2S"

        self._sender = SymmetricProvider(
            algorithm,
            send_key,
        )

        self._receiver = SymmetricProvider(
            algorithm,
            receive_key,
        )

        self._send_sequence = 0

        self._receive_sequence = 0

        self._closed = False

    def _check_open(self):

        if self._closed:

            raise SecureChannelError(
                "Secure channel is closed"
            )

    def _nonce(self, prefix, sequence):

        return prefix + sequence.to_bytes(
            8,
            "big",
        )

    def _associated_data(
        self,
        sequence,
        direction,
    ):

        return json.dumps(
            {
                "version": 1,
                "algorithm": self.algorithm,
                "sequence": sequence,
                "direction": direction,
                "record_type": "APPLICATION_DATA",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def encrypt(self, plaintext):

        self._check_open()

        if not isinstance(plaintext, bytes):

            raise TypeError(
                "Application data must be bytes"
            )

        if len(plaintext) > self.MAX_PLAINTEXT_SIZE:

            raise ValueError(
                "Application message exceeds size limit"
            )

        sequence = self._send_sequence

        if sequence >= self.MAX_RECORDS:

            self.close()

            raise SecureChannelError(
                "Record limit reached; reconnect required"
            )

        nonce = self._nonce(
            self._send_prefix,
            sequence,
        )

        aad = self._associated_data(
            sequence,
            self._send_direction,
        )

        try:

            ciphertext = self._sender.encrypt(
                nonce,
                plaintext,
                aad,
            )

        except Exception:

            self.close()

            raise

        self._send_sequence += 1

        return {
            "sequence": sequence,

            "ciphertext": base64.b64encode(
                ciphertext
            ).decode("ascii"),
        }

    def decrypt(self, record):

        self._check_open()

        try:

            if not isinstance(record, dict):

                raise ValueError(
                    "Invalid encrypted record"
                )

            if set(record) != {
                "sequence",
                "ciphertext",
            }:

                raise ValueError(
                    "Unexpected record fields"
                )

            sequence = record["sequence"]

            if type(sequence) is not int:

                raise ValueError(
                    "Invalid sequence number"
                )

            if sequence != self._receive_sequence:

                raise ValueError(
                    "Replayed or out-of-order record"
                )

            if sequence >= self.MAX_RECORDS:

                raise ValueError(
                    "Record limit reached"
                )

            encoded = record["ciphertext"]

            max_encoded_size = 4 * (
                (self.MAX_PLAINTEXT_SIZE + 16 + 2)
                // 3
            )

            if (
                not isinstance(encoded, str)
                or len(encoded) > max_encoded_size
            ):

                raise ValueError(
                    "Invalid ciphertext size"
                )

            ciphertext = base64.b64decode(
                encoded,
                validate=True,
            )

            if not (
                16 <= len(ciphertext)
                <= self.MAX_PLAINTEXT_SIZE + 16
            ):

                raise ValueError(
                    "Invalid ciphertext length"
                )

            nonce = self._nonce(
                self._receive_prefix,
                sequence,
            )

            aad = self._associated_data(
                sequence,
                self._receive_direction,
            )

            plaintext = self._receiver.decrypt(
                nonce,
                ciphertext,
                aad,
            )

        except (
            InvalidTag,
            ValueError,
            TypeError,
            KeyError,
        ) as error:

            self.close()

            raise SecureChannelError(
                "Encrypted record rejected"
            ) from error

        self._receive_sequence += 1

        return plaintext

    def close(self):

        self._closed = True

        self._sender = None

        self._receiver = None
