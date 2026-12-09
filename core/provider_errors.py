"""Exceptions related to cryptographic provider availability."""


class ProviderUnavailableError(RuntimeError):

    def __init__(self, algorithm, reason):

        self.algorithm = algorithm
        self.reason = reason

        super().__init__(
            f"Provider unavailable for {algorithm}: {reason}"
        )