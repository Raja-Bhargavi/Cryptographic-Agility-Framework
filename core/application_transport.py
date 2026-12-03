"""Single encrypted request/response on an authenticated connection."""
from core.secure_channel import SecureChannel, SecureChannelError
from providers.symmetric_provider import SymmetricProvider

def validate_aeads(values):
    if not isinstance(values, (list, tuple)) or not values:
        raise ValueError("Invalid AEAD list")
    if any(not isinstance(a, str) or a not in SymmetricProvider.SUPPORTED_ALGORITHMS for a in values):
        raise ValueError("Unsupported AEAD")
    if len(set(values)) != len(values):
        raise ValueError("Duplicate AEAD")
    return list(values)

def choose_aead(client, server):
    client, server = validate_aeads(client), validate_aeads(server)
    return next((a for a in server if a in client), None)

def failure():
    return {"status": "FAILED", "application_status": "FAILED", "security_event": "INVALID_NETWORK_MESSAGE", "reason": "Application exchange rejected or interrupted"}

def exchange_client(file, send, receive, key, transcript, algorithm, data):
    channel = SecureChannel(key, transcript, "client", algorithm)
    try:
        send(file, channel.encrypt(data))
        response = channel.decrypt(receive(file))
        return {"application_status": "SUCCESS", "application_response": response}
    except (SecureChannelError, OSError, ValueError, TypeError, KeyError):
        return failure()
    finally:
        channel.close()

def exchange_server(file, send, receive, key, transcript, algorithm, handler):
    channel = SecureChannel(key, transcript, "server", algorithm)
    try:
        data = channel.decrypt(receive(file))
        response = handler(data)
        send(file, channel.encrypt(response))
        return {"application_status": "SUCCESS"}
    except (SecureChannelError, OSError, ValueError, TypeError, KeyError):
        return failure()
    finally:
        channel.close()
