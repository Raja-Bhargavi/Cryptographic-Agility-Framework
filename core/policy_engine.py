"""Security policy definitions, validation and configuration loading."""

import json
from pathlib import Path

from core.algorithm_registry import (
    get_algorithm,
    list_key_establishment_algorithms,
)


VALID_MODES = {
    "CLASSICAL_ONLY",
    "PQC_PREFERRED",
    "PQC_ONLY",
    "HYBRID_REQUIRED",
}


class PolicyError(ValueError):
    """Raised when a cryptographic policy is invalid."""


def validate_policy(policy):
    """Validate policy structure and security restrictions."""

    if not isinstance(policy, dict):
        raise PolicyError("Policy must be a dictionary")

    required = {"mode", "allowed", "preference"}
    missing = required - set(policy)

    if missing:
        raise PolicyError(
            f"Missing policy fields: {sorted(missing)}"
        )

    if not isinstance(policy["mode"], str):
        raise PolicyError("'mode' must be a string")

    if policy["mode"] not in VALID_MODES:
        raise PolicyError(
            f"Unsupported policy mode: {policy['mode']}"
        )

    if not isinstance(policy["allowed"], list):
        raise PolicyError("'allowed' must be a list")

    if not isinstance(policy["preference"], list):
        raise PolicyError("'preference' must be a list")

    algorithms = policy["allowed"] + policy["preference"]

    if not all(isinstance(a, str) for a in algorithms):
        raise PolicyError("Algorithm names must be strings")

    if len(policy["allowed"]) != len(set(policy["allowed"])):
        raise PolicyError("Duplicate algorithms in allowed list")

    if len(policy["preference"]) != len(set(policy["preference"])):
        raise PolicyError("Duplicate algorithms in preference list")

    # Obtain supported mechanisms dynamically from the registry.
    supported_algorithms = set(
        list_key_establishment_algorithms(
            implemented_only=True
        )
    )

    unknown = set(policy["allowed"]) - supported_algorithms

    if unknown:
        raise PolicyError(
            f"Unsupported algorithms in allowed list: {sorted(unknown)}"
        )

    if not set(policy["preference"]).issubset(
        set(policy["allowed"])
    ):
        raise PolicyError(
            "Every preferred algorithm must also be allowed"
        )

    if not policy["allowed"]:
        raise PolicyError("'allowed' cannot be empty")

    if not policy["preference"]:
        raise PolicyError("'preference' cannot be empty")

    # Validate algorithm categories using registry metadata.
    required_family = {
        "CLASSICAL_ONLY": "classical",
        "PQC_ONLY": "pqc",
        "HYBRID_REQUIRED": "hybrid",
    }.get(policy["mode"])

    if required_family is not None:

        for algorithm in policy["allowed"]:

            metadata = get_algorithm(algorithm)

            if metadata["family"] != required_family:

                raise PolicyError(
                    f"{policy['mode']} policy cannot allow "
                    f"{algorithm}"
                )

    return True


def make_policy(mode="PQC_PREFERRED"):
    """Return a fresh policy dictionary."""

    if mode == "CLASSICAL_ONLY":

        policy = {
            "mode": mode,
            "allowed": ["X25519"],
            "preference": ["X25519"],
        }

    elif mode == "PQC_PREFERRED":

        policy = {
            "mode": mode,
            "allowed": [
                "X25519",
                "ML-KEM-768",
                "HYBRID-X25519-MLKEM768",
            ],
            "preference": [
                "HYBRID-X25519-MLKEM768",
                "ML-KEM-768",
                "X25519",
            ],
        }

    elif mode == "PQC_ONLY":

        algorithms = list_key_establishment_algorithms(
            implemented_only=True,
            family="pqc",
        )

        policy = {
            "mode": mode,
            "allowed": algorithms,
            "preference": algorithms.copy(),
        }

    elif mode == "HYBRID_REQUIRED":

        policy = {
            "mode": mode,
            "allowed": ["HYBRID-X25519-MLKEM768"],
            "preference": ["HYBRID-X25519-MLKEM768"],
        }

    else:

        raise PolicyError(f"Unknown mode: {mode}")

    validate_policy(policy)

    return policy


def load_policy(config_path):
    """Load and validate a policy from a JSON configuration file."""

    path = Path(config_path)

    try:

        with path.open("r", encoding="utf-8") as file:
            policy = json.load(file)

    except FileNotFoundError as exc:

        raise PolicyError(
            f"Policy configuration not found: {path}"
        ) from exc

    except json.JSONDecodeError as exc:

        raise PolicyError(
            f"Invalid JSON policy configuration: {exc}"
        ) from exc

    except OSError as exc:

        raise PolicyError(
            f"Unable to read policy configuration: {exc}"
        ) from exc

    validate_policy(policy)

    return policy
