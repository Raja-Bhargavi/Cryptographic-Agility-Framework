"""Central algorithm catalogue for the crypto-agility framework."""

from copy import deepcopy


def mechanism(
    family,
    purpose,
    provider,
    implemented=False,
    components=(),
    algorithm_family=None,
):
    """Create consistent algorithm metadata."""

    return {
        "family": family,
        "algorithm_family": algorithm_family or family,
        "purpose": purpose,
        "provider": provider,
        "implementation": (
            "implemented" if implemented else "not_implemented"
        ),
        "status": (
            "working_prototype" if implemented else "catalogued"
        ),
        "components": list(components),
    }


ALGORITHM_REGISTRY = {

    # Classical key establishment

    "X25519": mechanism(
        "classical",
        "key_establishment",
        "cryptography",
        implemented=True,
        algorithm_family="X25519",
    ),

    "X448": mechanism(
        "classical",
        "key_establishment",
        "cryptography",
        implemented=True,
        algorithm_family="X448",
    ),

    "ECDH-P256": mechanism(
        "classical",
        "key_establishment",
        "cryptography",
        implemented=True,
        algorithm_family="ECDH",
    ),

    "ECDH-P384": mechanism(
        "classical",
        "key_establishment",
        "cryptography",
        implemented=True,
        algorithm_family="ECDH",
    ),

    # Post-quantum key establishment

    "ML-KEM-512": mechanism(
        "pqc",
        "key_encapsulation",
        "liboqs",
        implemented=True,
        algorithm_family="ML-KEM",
    ),

    "ML-KEM-768": mechanism(
        "pqc",
        "key_encapsulation",
        "liboqs",
        implemented=True,
        algorithm_family="ML-KEM",
    ),

    "ML-KEM-1024": mechanism(
        "pqc",
        "key_encapsulation",
        "liboqs",
        implemented=True,
        algorithm_family="ML-KEM",
    ),

    "FrodoKEM-976-AES": mechanism(
        "pqc",
        "key_encapsulation",
        "liboqs",
        implemented=True,
        algorithm_family="FrodoKEM",
    ),

    # Hybrid key establishment

    "HYBRID-X25519-MLKEM768": mechanism(
        "hybrid",
        "hybrid_key_establishment",
        "cryptography + liboqs",
        implemented=True,
        components=("X25519", "ML-KEM-768"),
    ),

    "HYBRID-X25519-MLKEM512": mechanism(
        "hybrid",
        "hybrid_key_establishment",
        "cryptography + liboqs",
        implemented=True,
        components=("X25519", "ML-KEM-512"),
    ),

    "HYBRID-X25519-MLKEM1024": mechanism(
        "hybrid",
        "hybrid_key_establishment",
        "cryptography + liboqs",
        implemented=True,
        components=("X25519", "ML-KEM-1024"),
    ),

    "HYBRID-P256-MLKEM768": mechanism(
        "hybrid",
        "hybrid_key_establishment",
        "cryptography + liboqs",
        implemented=True,
        components=("ECDH-P256", "ML-KEM-768"),
    ),

    "HYBRID-P384-MLKEM1024": mechanism(
        "hybrid",
        "hybrid_key_establishment",
        "cryptography + liboqs",
        implemented=True,
        components=("ECDH-P384", "ML-KEM-1024"),
    ),

    # Authenticated encryption

    "AES-256-GCM": mechanism(
        "classical_symmetric",
        "authenticated_encryption",
        "cryptography",
        implemented=True,
    ),

    "CHACHA20-POLY1305": mechanism(
        "classical_symmetric",
        "authenticated_encryption",
        "cryptography",
        implemented=True,
    ),

    # Digital signatures

    "ECDSA-P256": mechanism(
        "classical",
        "digital_signature",
        "cryptography",
    ),

    "ML-DSA-44": mechanism(
        "pqc",
        "digital_signature",
        "liboqs",
        algorithm_family="ML-DSA",
    ),

    "ML-DSA-65": mechanism(
        "pqc",
        "digital_signature",
        "liboqs",
        algorithm_family="ML-DSA",
    ),

    "ML-DSA-87": mechanism(
        "pqc",
        "digital_signature",
        "liboqs",
        algorithm_family="ML-DSA",
    ),
}


KEY_ESTABLISHMENT_PURPOSES = {
    "key_establishment",
    "key_encapsulation",
    "hybrid_key_establishment",
}


def get_algorithm(name):
    """Return independent metadata for a registered algorithm."""

    item = ALGORITHM_REGISTRY.get(name)

    return deepcopy(item) if item else None


def list_algorithms():
    """Return all registered identifiers."""

    return sorted(ALGORITHM_REGISTRY)


def list_key_establishment_algorithms(
    implemented_only=True,
    family=None,
):
    """Return registered key-establishment mechanisms."""

    result = []

    for name, metadata in ALGORITHM_REGISTRY.items():

        if metadata["purpose"] not in KEY_ESTABLISHMENT_PURPOSES:
            continue

        if implemented_only:
            if metadata["implementation"] != "implemented":
                continue

        if family is not None:
            if metadata["family"] != family:
                continue

        result.append(name)

    return sorted(result)


def get_algorithm_components(name):
    """Return the component mechanisms of an algorithm."""

    metadata = get_algorithm(name)

    if metadata is None:
        raise ValueError(f"Unknown algorithm: {name}")

    return metadata["components"]


def get_dependent_algorithms(name):
    """Find all mechanisms that directly or indirectly depend on name."""

    if name not in ALGORITHM_REGISTRY:
        raise ValueError(f"Unknown algorithm: {name}")

    affected = {name}

    while True:
        previous = affected.copy()

        for algorithm, metadata in ALGORITHM_REGISTRY.items():

            if affected.intersection(metadata["components"]):
                affected.add(algorithm)

        if affected == previous:
            break

    return sorted(affected - {name})


def get_affected_algorithms(name):
    """Return a mechanism and all mechanisms dependent on it."""

    return sorted({
        name,
        *get_dependent_algorithms(name),
    })


def get_family_members(algorithm_family):
    """Return all members of a specific algorithm family."""

    return sorted(
        name
        for name, metadata in ALGORITHM_REGISTRY.items()
        if metadata["algorithm_family"] == algorithm_family
    )


def get_affected_family_algorithms(algorithm_family):
    """Find family members and their dependent mechanisms."""

    members = get_family_members(algorithm_family)

    if not members:
        raise ValueError(
            f"Unknown algorithm family: {algorithm_family}"
        )

    affected = set()

    for name in members:
        affected.update(get_affected_algorithms(name))

    return sorted(affected)
