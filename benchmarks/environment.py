"""Capture experimental environment metadata."""

import os
import platform
import subprocess
import sys

from datetime import datetime, timezone
from importlib.metadata import version

import psutil

from benchmarks.common import (
    SUMMARY_DIR,
    PROJECT_ROOT,
    write_json,
)


def git_value(*arguments):

    try:

        return subprocess.check_output(
            ["git", *arguments],
            cwd=PROJECT_ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()

    except (
        OSError,
        subprocess.CalledProcessError,
    ):

        return "Unavailable"


def cpu_model():

    try:

        with open(
            "/proc/cpuinfo",
            encoding="utf-8",
        ) as file:

            for line in file:

                if line.startswith(
                    "model name"
                ):

                    return line.split(
                        ":",
                        1,
                    )[1].strip()

    except OSError:

        pass

    return platform.processor()


def package_version(package):

    try:

        return version(package)

    except Exception:

        return "Unavailable"


def collect_environment():

    memory = psutil.virtual_memory()

    environment = {
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "operating_system": platform.platform(),

        "python_version": platform.python_version(),

        "architecture": platform.machine(),

        "cpu_model": cpu_model(),

        "logical_processors": os.cpu_count(),

        "physical_processors_visible": (
            psutil.cpu_count(logical=False)
        ),

        "memory_visible_gib": round(
            memory.total / (1024 ** 3),
            3,
        ),

        "wsl_environment": (
            "microsoft"
            in platform.release().lower()
        ),

        "python_executable": sys.executable,

        "git_commit": git_value(
            "rev-parse",
            "HEAD",
        ),

        "git_branch": git_value(
            "branch",
            "--show-current",
        ),

        "git_working_tree": git_value(
            "status",
            "--short",
        ),

        "packages": {
            package: package_version(package)
            for package in (
                "cryptography",
                "liboqs-python",
                "pytest",
                "streamlit",
                "pandas",
                "matplotlib",
                "psutil",
            )
        },
    }

    try:

        from providers.oqs_loader import load_oqs

        oqs = load_oqs()

        environment["liboqs_version"] = (
            oqs.oqs_version()
        )

        environment["enabled_kem_mechanisms"] = (
            list(
                oqs.get_enabled_kem_mechanisms()
            )
        )

    except Exception as exc:

        environment["liboqs_error"] = str(exc)

    return environment


def main():

    environment = collect_environment()

    path = SUMMARY_DIR / "environment.json"

    write_json(
        path,
        environment,
    )

    print(
        "Experimental environment recorded:"
    )

    for key, value in environment.items():

        print(
            f"{key}: {value}"
        )

    print(
        f"\nSaved to: {path}"
    )


if __name__ == "__main__":

    main()