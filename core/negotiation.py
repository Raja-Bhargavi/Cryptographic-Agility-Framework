
"""Capability negotiation with independent client and server policies."""

from core.policy_engine import validate_policy


def negotiate(
    client_capabilities,
    server_capabilities,
    client_policy,
    server_policy=None,
):
    """
    Select an algorithm supported by both peers and permitted by
    both security policies.

    If server_policy is omitted, client_policy is temporarily used
    for backward compatibility with existing tests.
    """

    validate_policy(client_policy)

    if server_policy is None:
        server_policy = client_policy

    validate_policy(server_policy)

    client = set(client_capabilities)
    server = set(server_capabilities)

    client_allowed = set(client_policy["allowed"])
    server_allowed = set(server_policy["allowed"])

    common = client & server

    # An algorithm must be permitted by both policies.
    eligible = common & client_allowed & server_allowed

    # Include all relevant algorithms so rejected choices are audited too.
    candidates = list(dict.fromkeys(
        client_policy["preference"]
        + server_policy["preference"]
        + sorted(client_allowed)
        + sorted(server_allowed)
        + sorted(common)
    ))

    audit = []

    for algorithm in candidates:
        if algorithm not in common:
            decision = "REJECTED"
            reason = "Not supported by both peers."

        elif algorithm not in client_allowed:
            decision = "REJECTED"
            reason = "Not permitted by the client's security policy."

        elif algorithm not in server_allowed:
            decision = "REJECTED"
            reason = "Not permitted by the server's security policy."

        else:
            decision = "ELIGIBLE"
            reason = (
                "Supported by both peers and permitted by both policies."
            )

        audit.append({
            "algorithm": algorithm,
            "decision": decision,
            "reason": reason,
        })

    # Lower combined preference rank means a stronger overall preference.
    client_ranks = {
        algorithm: index
        for index, algorithm in enumerate(client_policy["preference"])
    }

    server_ranks = {
        algorithm: index
        for index, algorithm in enumerate(server_policy["preference"])
    }

    selected_algorithm = None

    if eligible:
        selected_algorithm = min(
            eligible,
            key=lambda algorithm: (
                client_ranks.get(
                    algorithm, len(client_ranks) + 1
                )
                + server_ranks.get(
                    algorithm, len(server_ranks) + 1
                ),
                server_ranks.get(
                    algorithm, len(server_ranks) + 1
                ),
                client_ranks.get(
                    algorithm, len(client_ranks) + 1
                ),
                algorithm,
            ),
        )

    if selected_algorithm is not None:
        status = "SUCCESS"
        reason = (
            "Selected the mutually supported algorithm permitted by "
            "both policies, using combined preference ranking."
        )

        for entry in audit:
            if (
                entry["decision"] == "ELIGIBLE"
                and entry["algorithm"] != selected_algorithm
            ):
                entry["decision"] = "NOT_SELECTED"
                entry["reason"] = (
                    "Permitted by both policies, but another eligible "
                    "algorithm had a better combined preference ranking."
                )

    else:
        status = "REJECTED"
        reason = (
            "No mutually supported algorithm satisfies both "
            "client and server security policies."
        )

    return {
        "status": status,
        "selected_algorithm": selected_algorithm,
        "common_algorithms": sorted(common),
        "eligible_algorithms": sorted(eligible),
        "reason": reason,
        "audit": audit,
    }
