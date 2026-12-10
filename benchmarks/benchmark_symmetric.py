"""Benchmark authenticated symmetric encryption."""

import secrets

from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    ChaCha20Poly1305,
)

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    measure,
    record_measurements,
    write_csv,
    print_summary,
)


ALGORITHMS = {
    "AES-256-GCM": AESGCM,
    "CHACHA20-POLY1305": ChaCha20Poly1305,
}


PAYLOAD_SIZES = [
    128,
    1024,
    4096,
    16384,
    65536,
]


def benchmark_aead(
    factory,
    payload_size,
    iterations,
    warmup,
):

    key = secrets.token_bytes(32)

    cipher = factory(key)

    payload = secrets.token_bytes(
        payload_size
    )

    aad = b"crypto-agility-benchmark"

    nonce_prefix = secrets.token_bytes(4)

    counter = 0

    def encrypt():

        nonlocal counter

        nonce = (
            nonce_prefix
            + counter.to_bytes(8, "big")
        )

        counter += 1

        return cipher.encrypt(
            nonce,
            payload,
            aad,
        )

    encryption_times = measure(
        encrypt,
        iterations=iterations,
        warmup=warmup,
    )

    nonce = (
        nonce_prefix
        + counter.to_bytes(8, "big")
    )

    ciphertext = cipher.encrypt(
        nonce,
        payload,
        aad,
    )

    def decrypt():

        return cipher.decrypt(
            nonce,
            ciphertext,
            aad,
        )

    if decrypt() != payload:

        raise RuntimeError(
            "AEAD plaintext verification failed"
        )

    decryption_times = measure(
        decrypt,
        iterations=iterations,
        warmup=warmup,
    )

    return (
        encryption_times,
        decryption_times,
        len(ciphertext),
    )


def main(
    iterations=100,
    warmup=10,
):

    raw_rows = []

    summary_rows = []

    for algorithm, factory in ALGORITHMS.items():

        for size in PAYLOAD_SIZES:

            encrypt_times, decrypt_times, ciphertext_size = (
                benchmark_aead(
                    factory,
                    size,
                    iterations,
                    warmup,
                )
            )

            for operation, values in (
                ("encryption", encrypt_times),
                ("decryption", decrypt_times),
            ):

                record_measurements(
                    raw_rows,
                    summary_rows,
                    {
                        "algorithm": algorithm,
                        "operation": operation,
                        "payload_bytes": size,
                        "ciphertext_bytes": ciphertext_size,
                        "tag_overhead_bytes": (
                            ciphertext_size - size
                        ),
                    },
                    values,
                )

                print_summary(
                    f"{algorithm} {operation} {size} B",
                    values,
                )

    for row in summary_rows:

        elapsed_seconds = (
            row["mean_ms"] / 1000
        )

        row["throughput_mib_per_second"] = (
            row["payload_bytes"]
            / elapsed_seconds
            / (1024 ** 2)
            if elapsed_seconds > 0
            else 0
        )

    write_csv(
        RAW_DIR / "symmetric_timings.csv",
        raw_rows,
    )

    write_csv(
        SUMMARY_DIR / "symmetric_summary.csv",
        summary_rows,
    )

    print(
        "\nSymmetric benchmark completed"
    )


if __name__ == "__main__":

    main()