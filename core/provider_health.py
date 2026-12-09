"""Runtime health assessment of cryptographic providers."""

from core.algorithm_registry import (
    get_algorithm,
    list_key_establishment_algorithms,
)

from core.provider_manager import (
    get_provider,
    execute_key_establishment,
)

from core.provider_errors import ProviderUnavailableError


def inspect_algorithm(algorithm, *, self_test=False):
    """Check whether an algorithm is currently usable."""

    result = {
        "algorithm": algorithm,
        "family": None,
        "provider": None,
        "available": False,
        "status": "UNAVAILABLE",
        "reason": None,
        "self_test": "NOT_RUN",
    }

    try:

        metadata = get_algorithm(algorithm)

        if metadata is None:
            raise ValueError("Unknown algorithm")

        result["family"] = metadata["family"]
        result["provider"] = metadata["provider"]

        if self_test:

            exchange = execute_key_establishment(algorithm)

            if (
                exchange.get("status") != "SUCCESS"
                or exchange.get("keys_match") is not True
            ):

                raise RuntimeError(
                    "Cryptographic self-test failed"
                )

            result["self_test"] = "PASSED"

        else:

            get_provider(algorithm)

        result["available"] = True
        result["status"] = "AVAILABLE"

    except ProviderUnavailableError as exc:

        result["reason"] = exc.reason

    except (ValueError, RuntimeError, OSError, KeyError) as exc:

        result["reason"] = str(exc)

    if self_test and not result["available"]:

        result["self_test"] = "FAILED"

    return result


def provider_health_report(
    algorithms=None,
    *,
    self_test=False,
):
    """Generate a runtime provider health report."""

    if algorithms is None:

        algorithms = list_key_establishment_algorithms(
            implemented_only=True
        )

    return {
        algorithm: inspect_algorithm(
            algorithm,
            self_test=self_test,
        )

        for algorithm in dict.fromkeys(algorithms)
    }


def filter_runtime_capabilities(capabilities):
    """Remove unavailable algorithms while preserving order."""

    report = provider_health_report(capabilities)

    return [
        algorithm

        for algorithm in report

        if report[algorithm]["available"]
    ]