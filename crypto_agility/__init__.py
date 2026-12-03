"""Application-facing request/response API."""
import json
from client.threat_aware_client import ThreatAwareClient
from server.threat_aware_server import ThreatAwareServer

class SecureClient(ThreatAwareClient):
    def request(self, host, port, payload, *, aeads=("AES-256-GCM", "CHACHA20-POLY1305")):
        result = self.connect(host, port, application_data=json.dumps(payload).encode(), aeads=aeads)
        if result.get("application_status") != "SUCCESS":
            raise RuntimeError(result.get("reason", "Secure request failed"))
        return json.loads(result["application_response"])

class SecureServer(ThreatAwareServer):
    def serve_request(self, host, port, handler, *, aeads=("AES-256-GCM", "CHACHA20-POLY1305")):
        def handle(data):
            return json.dumps(handler(json.loads(data))).encode()
        return self.serve_once(host, port, application_handler=handle, aeads=aeads)
