"""Execute and archive the complete experimental evaluation."""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys

from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter


ROOT = Path(__file__).resolve().parents[1]

RESULTS = ROOT / "results"

ARCHIVE_ROOT = (
    Path.home()
    / "crypto-agility-experiments"
    / "runs"
)


def git_output(*arguments):

    return subprocess.check_output(
        ["git", *arguments],
        cwd=ROOT,
        text=True,
    ).strip()


def build_commands():

    return [
        ("environment", []),

        ("benchmark_providers", []),

        ("benchmark_negotiation", []),

        ("benchmark_symmetric", []),

        (
            "benchmark_tcp",
            [
                "--iterations", "100",
                "--warmup", "10",
                "--seed", "42",
            ],
        ),

        (
            "benchmark_network_overhead",
            [
                "--iterations", "10",
            ],
        ),

        (
            "benchmark_applications",
            [
                "--iterations", "100",
                "--warmup", "10",
                "--seed", "42",
            ],
        ),

        (
            "benchmark_migration",
            [
                "--iterations", "100",
                "--warmup", "5",
                "--seed", "42",
            ],
        ),

        (
            "benchmark_interleaved",
            [
                "--iterations", "300",
                "--warmup", "20",
                "--seed", "42",
            ],
        ),

        ("validate_results", []),

        ("generate_graphs", []),
    ]


def run_module(
    module,
    arguments,
    environment,
    log,
):

    command = [
        sys.executable,
        "-u",
        "-m",
        f"benchmarks.{module}",
        *arguments,
    ]

    heading = (
        "\n" + "=" * 70
        + "\n"
        + " ".join(command)
        + "\n"
    )

    print(heading)

    log.write(heading)

    log.flush()

    start = perf_counter()

    with subprocess.Popen(
        command,
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    ) as process:

        for line in process.stdout:

            print(
                line,
                end="",
            )

            log.write(line)

        return_code = process.wait()

    elapsed = perf_counter() - start

    log.flush()

    if return_code != 0:

        raise RuntimeError(
            f"{module} failed with exit code "
            f"{return_code}"
        )

    return {
        "module": module,
        "arguments": arguments,
        "duration_seconds": elapsed,
        "status": "SUCCESS",
    }


def write_checksums(directory):

    records = []

    for path in sorted(
        directory.rglob("*")
    ):

        if not path.is_file():

            continue

        if path.name == "SHA256SUMS.txt":

            continue

        digest = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

        relative = path.relative_to(
            directory
        )

        records.append(
            f"{digest}  {relative.as_posix()}"
        )

    destination = (
        directory / "SHA256SUMS.txt"
    )

    destination.write_text(
        "\n".join(records) + "\n",
        encoding="utf-8",
    )


def main(allow_dirty=False):

    commit = git_output(
        "rev-parse",
        "HEAD",
    )

    tracked_changes = git_output(
        "status",
        "--porcelain",
        "--untracked-files=no",
    )

    if tracked_changes and not allow_dirty:

        raise RuntimeError(
            "Tracked files contain uncommitted changes. "
            "Commit benchmark code before final execution."
        )

    timestamp = datetime.now(
        timezone.utc
    ).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    run_id = (
        f"{timestamp}-{commit[:8]}"
    )

    archive = ARCHIVE_ROOT / run_id

    archive.mkdir(
        parents=True,
        exist_ok=False,
    )

    environment = os.environ.copy()

    environment["CRYPTO_AGILITY_PSK"] = (
        secrets.token_hex(32)
    )

    environment["PYTHONUNBUFFERED"] = "1"

    environment["MPLBACKEND"] = "Agg"

    manifest = {
        "run_id": run_id,
        "git_commit": commit,
        "git_branch": git_output(
            "rev-parse",
            "--abbrev-ref",
            "HEAD",
        ),
        "tracked_changes": tracked_changes,
        "git_status": git_output(
            "status",
            "--short",
        ),
        "started_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "python_version": sys.version,
        "commands": build_commands(),
        "completed_modules": [],
        "status": "RUNNING",
    }

    manifest_path = (
        archive / "manifest.json"
    )

    start = perf_counter()

    try:

        if RESULTS.exists():

            shutil.move(
                str(RESULTS),
                str(archive / "previous_results"),
            )

        RESULTS.mkdir(
            parents=True,
            exist_ok=True,
        )

        with (
            archive / "execution.log"
        ).open(
            "w",
            encoding="utf-8",
        ) as log:

            for module, arguments in build_commands():

                result = run_module(
                    module,
                    arguments,
                    environment,
                    log,
                )

                manifest[
                    "completed_modules"
                ].append(result)

                manifest_path.write_text(
                    json.dumps(
                        manifest,
                        indent=2,
                    ),
                    encoding="utf-8",
                )

        manifest["status"] = "SUCCESS"

    except BaseException as exc:

        manifest["status"] = "FAILED"

        manifest["error"] = (
            f"{type(exc).__name__}: {exc}"
        )

        raise

    finally:

        manifest["duration_seconds"] = (
            perf_counter() - start
        )

        manifest["finished_utc"] = (
            datetime.now(
                timezone.utc
            ).isoformat()
        )

        manifest_path.write_text(
            json.dumps(
                manifest,
                indent=2,
            ),
            encoding="utf-8",
        )

        if RESULTS.exists():

            shutil.copytree(
                RESULTS,
                archive / "results",
            )

        write_checksums(archive)

        print("\nExperiment status:", manifest["status"])

        print("Archive:", archive)

        print(
            "Duration:",
            manifest["duration_seconds"],
            "seconds",
        )


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Permit development runs with tracked changes",
    )

    parser.add_argument(
        "--plan",
        action="store_true",
        help="Display commands without executing them",
    )

    args = parser.parse_args()

    if args.plan:

        for module, arguments in build_commands():

            print(
                "python -m benchmarks."
                + module
                + " "
                + " ".join(arguments)
            )

    else:

        main(
            allow_dirty=args.allow_dirty
        )