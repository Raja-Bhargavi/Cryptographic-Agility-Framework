import socket
import time
from concurrent.futures import ThreadPoolExecutor
import pytest
from client.client import request_negotiation
from server.server import run_server_once

@pytest.mark.parametrize("algorithm", ["X25519", "ML-KEM-768", "HYBRID-X25519-MLKEM768"])
@pytest.mark.parametrize("aead", ["AES-256-GCM", "CHACHA20-POLY1305"])
def test_encrypted_request(algorithm, aead):
    policy = {"mode": "PQC_PREFERRED", "allowed": [algorithm], "preference": [algorithm]}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run_server_once, "127.0.0.1", port, [algorithm], policy, application_handler=lambda data: b"ACK:" + data, aeads=[aead])
        for attempt in range(20):
            try:
                result = request_negotiation("127.0.0.1", port, [algorithm], policy, application_data=b"order 101", aeads=[aead])
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            pytest.fail("Server did not start")
        server = future.result(timeout=15)
    assert result["status"] == server["status"] == "SUCCESS"
    assert result["selected_aead"] == aead
    assert result["application_response"] == b"ACK:order 101"
    assert server["application_status"] == "SUCCESS"
