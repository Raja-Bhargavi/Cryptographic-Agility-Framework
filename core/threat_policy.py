"""Dependency-aware cryptographic policy adaptation."""

from copy import deepcopy

from core.policy_engine import validate_policy
from core.algorithm_registry import get_algorithm


MODE_FAMILIES = {
    "CLASSICAL_ONLY": "classical",
    "PQC_ONLY": "pqc",
    "HYBRID_REQUIRED": "hybrid",
}


def adapt_policy(policy, blocked_algorithms):

    validate_policy(policy)

    blocked = set(blocked_algorithms)

    original = deepcopy(policy)
    updated = deepcopy(policy)

    updated["allowed"] = [
        algorithm
        for algorithm in policy["allowed"]
        if algorithm not in blocked
    ]

    updated["preference"] = [
        algorithm
        for algorithm in policy["preference"]
        if algorithm in updated["allowed"]
    ]

    required_family = MODE_FAMILIES.get(
        updated["mode"]
    )

    if required_family is not None:

        updated["allowed"] = [
            algorithm
            for algorithm in updated["allowed"]
            if get_algorithm(algorithm)["family"]
            == required_family
        ]

        updated["preference"] = [
            algorithm
            for algorithm in updated["preference"]
            if algorithm in updated["allowed"]
        ]

    removed = sorted(
        set(original["allowed"])
        - set(updated["allowed"])
    )

    if not updated["allowed"]:

        return {
            "status": "BLOCKED",
            "original_policy": original,
            "updated_policy": None,
            "removed_algorithms": removed,
            "reason": (
                "No permitted algorithm remains after "
                "applying security restrictions."
            ),
        }

    # Previously allowed but unranked mechanisms may remain.
    # Preserve their eligibility without adding new algorithms.
    if not updated["preference"]:

        updated["preference"] = list(
            updated["allowed"]
        )

    validate_policy(updated)

    status = (
        "UNCHANGED"
        if updated == original
        else "UPDATED"
    )

    return {
        "status": status,
        "original_policy": original,
        "updated_policy": updated,
        "removed_algorithms": removed,
        "reason": (
            "Security restrictions applied without "
            "expanding the original allowlist."
        ),
    }
