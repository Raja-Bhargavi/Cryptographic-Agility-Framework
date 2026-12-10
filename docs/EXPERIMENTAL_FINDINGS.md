:::writing{variant="document" id="58219"}
# Experimental Findings

## Cryptographic Agility for Post-Quantum Migration

### 1. Experimental objective

The objective of the experimental evaluation is to assess the feasibility, correctness, performance and resilience of a modular cryptographic agility framework supporting classical, post-quantum and hybrid key-establishment mechanisms.

### 2. Functional evaluation

The framework supports 13 key-establishment mechanisms, consisting of four classical, four post-quantum and five hybrid mechanisms.

The verified development checkpoint successfully passed 315 automated regression tests.

### 3. Authenticated handshake performance

The preliminary full-scale TCP experiment evaluated 100 handshakes for each of the 13 mechanisms.

| Mechanism | Median latency (ms) |
|---|---:|
| X25519 | 1.704 |
| ML-KEM-768 | 1.804 |
| Hybrid X25519 + ML-KEM-768 | 2.196 |
| FrodoKEM-976-AES | 4.658 |

The observed median latency increase relative to X25519 was approximately 5.91% for ML-KEM-768 and 28.90% for the representative hybrid mechanism.

### 4. Communication overhead

The serialized authenticated handshake sizes were 1,559 bytes for X25519, 4,547 bytes for ML-KEM-768 and 4,977 bytes for the representative hybrid mechanism.

These measurements include serialized protocol messages but exclude TCP/IP headers and retransmission overhead.

### 5. Application independence

Three representative applications were evaluated: e-commerce, messaging and file transfer.

The experiment covered 18 configurations combining three key-establishment mechanisms and two authenticated encryption algorithms.

All 1,800 application exchanges produced the expected business responses without algorithm-specific changes to the application handlers.

### 6. Threat-driven migration

An authorized simulated X25519 deprecation advisory triggered migration to ML-KEM-768.

The median advisory processing latency was 0.282 ms, while the median combined response and reconnection latency was 2.808 ms.

All 100 executions of this migration scenario produced the expected result.

### 7. Compatibility and provider resilience

Six migration and failure-handling scenarios were evaluated over 600 executions.

All scenarios produced their expected outcomes, including secure rejection of incompatible legacy connections, rejection of unauthorized advisory effects, permitted classical fallback, strict PQC policy enforcement and recovery of PQC availability.

### 8. Experimental limitations

The framework is an experimental Python-based prototype using a custom authenticated communication protocol rather than a production TLS implementation.

Experiments were conducted using localhost communication in a WSL environment. Application payloads were synthetic and relatively small.

Security advisories and provider failures were simulated under controlled conditions. Migration was performed on new connections rather than through live rekeying of established sessions.

The observed correctness rates apply to the tested scenarios and do not establish universal reliability or formal cryptographic security.

### 9. Conclusion

The experimental results demonstrate the feasibility of integrating cryptographic abstraction, policy-driven negotiation, threat-aware adaptation and provider resilience within a common application-independent framework.

The results support further investigation of cryptographic agility as an enabling mechanism for controlled post-quantum migration.

### 10. Dataset provenance

The numerical results in this document correspond to the development evaluation associated with Git commit `66d4466`.

The final unified experimental run must be recorded separately with its Git commit, environment information, dataset validation report and archived results. Numerical values must be updated or explicitly identified by experimental run before dissertation submission.
:::