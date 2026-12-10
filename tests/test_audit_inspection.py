import json

import pytest

from tools.inspect_audit_logs import (
    find_sensitive_fields,
    inspect_directory,
)


def test_safe_audit_record():

    record = {
        "status": "SUCCESS",
        "selected_algorithm": "ML-KEM-768",
        "key_length": 32,
        "keys_match": True,
    }

    assert find_sensitive_fields(record) == []


@pytest.mark.parametrize(
    "field",
    [
        "session_key",
        "private_key",
        "shared_secret",
        "psk",
        "plaintext",
        "application_response",
    ],
)
def test_sensitive_field_detection(field):

    record = {
        field: "synthetic-test-value"
    }

    assert find_sensitive_fields(record) == [
        f"$.{field}"
    ]


def test_nested_sensitive_field():

    record = {
        "execution": {
            "session_key": "synthetic-test-value"
        }
    }

    assert find_sensitive_fields(record) == [
        "$.execution.session_key"
    ]


def test_sensitive_field_inside_list():

    record = {
        "records": [
            {"status": "SUCCESS"},
            {"private_key": "synthetic-test-value"},
        ]
    }

    assert find_sensitive_fields(record) == [
        "$.records[1].private_key"
    ]


def test_null_sensitive_field():

    assert find_sensitive_fields(
        {"session_key": None}
    ) == []


def test_jsonl_inspection(tmp_path):

    path = tmp_path / "audit.jsonl"

    records = [
        {"status": "SUCCESS"},
        {"session_key": "synthetic-test-value"},
    ]

    path.write_text(
        "\n".join(
            json.dumps(record)
            for record in records
        )
    )

    report = inspect_directory(tmp_path)

    assert report["files_scanned"] == 1

    assert report["records_scanned"] == 2

    assert len(report["findings"]) == 1

    assert (
        "synthetic-test-value"
        not in json.dumps(report)
    )


def test_malformed_json(tmp_path):

    path = tmp_path / "invalid.json"

    path.write_text("{invalid")

    report = inspect_directory(tmp_path)

    assert len(report["errors"]) == 1


def test_missing_directory(tmp_path):

    report = inspect_directory(
        tmp_path / "missing"
    )

    assert len(report["errors"]) == 1