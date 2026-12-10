"""Inspect runtime audit records for sensitive field names."""

import argparse
import json
import sys

from pathlib import Path


SENSITIVE_FIELDS = {
    "session_key",
    "shared_secret",
    "private_key",
    "secret_key",
    "psk",
    "pre_shared_key",
    "traffic_key",
    "client_traffic_key",
    "server_traffic_key",
    "encryption_key",
    "decryption_key",
    "client_write_key",
    "server_write_key",
    "application_data",
    "application_response",
    "plaintext",
    "password",
    "access_token",
}


def find_sensitive_fields(value, path="$"):

    findings = []

    if isinstance(value, dict):

        for key, item in value.items():

            location = f"{path}.{key}"

            if (
                key.lower() in SENSITIVE_FIELDS
                and item is not None
                and item != ""
            ):

                findings.append(location)

            findings.extend(
                find_sensitive_fields(
                    item,
                    location,
                )
            )

    elif isinstance(value, list):

        for index, item in enumerate(value):

            findings.extend(
                find_sensitive_fields(
                    item,
                    f"{path}[{index}]",
                )
            )

    return findings


def read_records(path):

    text = path.read_text(
        encoding="utf-8"
    ).strip()

    if not text:

        return []

    if path.suffix == ".jsonl":

        return [
            json.loads(line)
            for line in text.splitlines()
            if line.strip()
        ]

    document = json.loads(text)

    if isinstance(document, list):

        return document

    return [document]


def inspect_directory(directory):

    directory = Path(directory)

    report = {
        "files_scanned": 0,
        "records_scanned": 0,
        "findings": [],
        "errors": [],
    }

    if not directory.is_dir():

        report["errors"].append(
            f"Directory does not exist: {directory}"
        )

        return report

    paths = sorted(
        list(directory.rglob("*.json"))
        + list(directory.rglob("*.jsonl"))
    )

    for path in paths:

        report["files_scanned"] += 1

        try:

            records = read_records(path)

        except (
            OSError,
            UnicodeError,
            json.JSONDecodeError,
        ) as exc:

            report["errors"].append(
                {
                    "file": str(path),
                    "error": type(exc).__name__,
                }
            )

            continue

        for index, record in enumerate(
            records,
            start=1,
        ):

            report["records_scanned"] += 1

            for location in find_sensitive_fields(
                record
            ):

                report["findings"].append(
                    {
                        "file": str(path),
                        "record": index,
                        "field": location,
                    }
                )

    return report


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--directory",
        default="logs",
    )

    args = parser.parse_args()

    report = inspect_directory(
        args.directory
    )

    print(
        json.dumps(
            report,
            indent=2,
        )
    )

    if (
        report["files_scanned"] == 0
        or report["records_scanned"] == 0
        or report["findings"]
        or report["errors"]
    ):

        return 1

    return 0


if __name__ == "__main__":

    sys.exit(main())