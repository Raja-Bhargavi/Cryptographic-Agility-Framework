"""Common interface for key-establishment providers."""

from abc import ABC, abstractmethod


class BaseProvider(ABC):
    """Uniform interface for classical, PQC and hybrid providers."""

    @abstractmethod
    def client_start(self):
        """
        Generate the client's public share and private state.

        Returns:
            (client_share, client_state)
        """
        raise NotImplementedError

    @abstractmethod
    def server_respond(self, client_share):
        """
        Process the client's share.

        Returns:
            (server_response, server_key)
        """
        raise NotImplementedError

    @abstractmethod
    def client_finish(self, server_response, client_state):
        """
        Complete the client's key establishment.

        Returns:
            client_key
        """
        raise NotImplementedError

    @abstractmethod
    def cleanup(self, client_state):
        """Release temporary private-key resources."""
        raise NotImplementedError
