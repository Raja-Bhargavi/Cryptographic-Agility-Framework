"""Controlled loading of the optional liboqs dependency."""

import ctypes
import ctypes.util
import importlib
import os
import sys

from pathlib import Path

from core.provider_errors import ProviderUnavailableError


def native_library_candidates():

    if sys.platform == "win32":
        names = ("oqs.dll", "liboqs.dll")

    elif sys.platform == "darwin":
        names = ("liboqs.dylib",)

    else:
        names = ("liboqs.so",)

    candidates = []

    install_path = os.environ.get("OQS_INSTALL_PATH")

    if install_path:

        root = Path(install_path)

        for directory in (
            root / "lib",
            root / "lib64",
            root / "bin",
            root,
        ):

            for name in names:

                candidate = directory / name

                if candidate.is_file():
                    candidates.append(str(candidate))

    discovered = ctypes.util.find_library("oqs")

    if discovered:
        candidates.append(discovered)

    candidates.extend(names)

    return list(dict.fromkeys(candidates))


def verify_native_library():

    for candidate in native_library_candidates():

        try:

            ctypes.CDLL(candidate)

            return True

        except OSError:

            continue

    raise ProviderUnavailableError(
        "liboqs",
        "Native library is missing or cannot be loaded.",
    )


def load_oqs():
    """Load liboqs on demand and reuse a successful import."""

    try:

        module = sys.modules.get("oqs")

        if module is None:

            verify_native_library()

            module = importlib.import_module("oqs")

        if not callable(
            getattr(
                module,
                "get_enabled_kem_mechanisms",
                None,
            )
        ):

            raise RuntimeError(
                "Invalid liboqs Python wrapper."
            )

        return module

    except ProviderUnavailableError:

        raise

    except (
        ImportError,
        OSError,
        RuntimeError,
        SystemExit,
    ) as exc:

        raise ProviderUnavailableError(
            "liboqs",
            f"Dependency initialization failed: "
            f"{type(exc).__name__}",
        ) from exc