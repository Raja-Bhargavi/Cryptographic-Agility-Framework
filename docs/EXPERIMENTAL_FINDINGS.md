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


## Final validated experimental evaluation

### Randomized provider-level key establishment

Each of the thirteen key-establishment mechanisms was evaluated using 300 randomized interleaved measurements.

| Mechanism | Median latency (ms) | P95 latency (ms) |
|---|---:|---:|
| ML-KEM-512 | 0.100 | 0.169 |
| ML-KEM-768 | 0.105 | 0.177 |
| ML-KEM-1024 | 0.135 | 0.238 |
| X25519 | 0.178 | 0.284 |
| ECDH-P256 | 0.247 | 0.381 |
| HYBRID-X25519-MLKEM768 | 0.299 | 0.505 |
| HYBRID-X25519-MLKEM512 | 0.301 | 0.501 |
| HYBRID-X25519-MLKEM1024 | 0.337 | 0.591 |
| HYBRID-P256-MLKEM768 | 0.390 | 0.634 |
| X448 | 0.735 | 1.139 |
| ECDH-P384 | 0.983 | 1.592 |
| HYBRID-P384-MLKEM1024 | 1.168 | 1.940 |
| FrodoKEM-976-AES | 2.375 | 3.678 |

ML-KEM-768 demonstrated approximately 40.85% lower median provider-level key-establishment latency than X25519 in the evaluated environment.

The representative X25519 and ML-KEM-768 hybrid demonstrated approximately 67.74% higher median provider-level latency than X25519.

### Authenticated TCP handshake evaluation

Each mechanism was evaluated using 100 authenticated TCP handshake measurements.

| Mechanism | Median latency (ms) | P95 latency (ms) |
|---|---:|---:|
| X25519 | 2.314 | 2.983 |
| ML-KEM-768 | 2.339 | 3.371 |
| HYBRID-X25519-MLKEM768 | 2.792 | 3.885 |
| FrodoKEM-976-AES | 6.118 | 8.210 |

Relative to X25519, ML-KEM-768 demonstrated approximately 1.10% higher median authenticated TCP handshake latency, while the representative hybrid demonstrated approximately 20.67% higher latency.

### Application correctness

The framework evaluated eighteen application and cryptographic configurations across e-commerce, messaging and file transfer workloads.

All 1,800 evaluated application exchanges produced the expected application responses.

### Threat-driven migration and provider resilience

| Scenario | Expected final outcome | Correct outcomes |
|---|---|---:|
| Authorized threat-driven migration | ML-KEM-768 | 100/100 |
| Legacy endpoint incompatibility | Rejected | 100/100 |
| Unauthorized advisory | X25519 retained | 100/100 |
| Permitted provider fallback | X25519 | 100/100 |
| Strict PQC provider failure | Rejected | 100/100 |
| Provider recovery | ML-KEM-768 | 100/100 |

All 600 evaluated migration and resilience scenarios produced their expected outcomes.

### Dataset validation

The automated dataset validator returned PASS for the final evaluated datasets.

### Interpretation

The experimental results demonstrate that the framework can perform policy-controlled migration between supported cryptographic mechanisms while preserving application functionality in the evaluated scenarios.

The results also demonstrate that post-quantum migration does not necessarily introduce substantial computational latency for every mechanism.

However, performance depends on algorithm selection, implementation, hardware, protocol overhead and experimental conditions.

These findings should not be generalized to all network environments, production workloads or cryptographic implementations.



:::writing{variant="document" id="83721"}
## Final migration latency evaluation

The threat-driven migration and provider resilience experiments were evaluated using 100 repetitions per scenario.

| Scenario | Median combined latency (ms) | Mean (ms) | P95 (ms) |
|---|---:|---:|---:|
| Authorized threat-driven migration | 3.274 | 3.760 | 6.162 |
| Legacy endpoint rejection | 1.736 | 2.023 | 3.464 |
| Unauthorized advisory | 3.142 | 3.581 | 5.419 |
| Provider fallback | 3.177 | 3.825 | 5.312 |
| Strict PQC rejection | 1.419 | 1.607 | 2.478 |
| Provider recovery | 3.181 | 3.546 | 5.510 |

The authorized threat-driven migration experiment recorded a median threat assessment and policy adaptation latency of 0.346 ms, a median reconnection latency of 2.950 ms and a median combined latency of 3.274 ms.

All 600 migration and provider resilience experiments produced their expected outcomes.

The provider fallback experiment recorded a maximum latency of 38.829 ms, demonstrating the presence of occasional latency variability. The cause of this variability was not independently isolated.

Migration measurements represent policy adaptation and establishment or rejection of new connections. They do not represent transparent migration of active sessions.

## Experimental provenance

- Experiment date: 10 December 2026.
- Run identifier: 20261210T084004980622Z-eb3e8e0f.
- Source commit: eb3e8e0f7e6c422a6d7c99c4b8008090fabe5a68.
- Source branch: master.
- Reported tracked working-tree changes: none.
- Python version: 3.12.3.
- Completed benchmark pipeline modules: 11/11.
- Pipeline execution status: SUCCESS.
- Total pipeline execution time: 61.362 seconds.

The final benchmark pipeline included environment collection, provider benchmarking, negotiation benchmarking, symmetric encryption benchmarking, authenticated TCP benchmarking, communication overhead measurement, application benchmarking, migration benchmarking, randomized interleaved provider benchmarking, automated dataset validation and research figure generation.

The benchmark source commit is recorded separately from subsequent documentation and audit inspection commits to preserve experimental provenance.

## Final research conclusion

The evaluated prototype demonstrates the feasibility of separating application business logic from cryptographic provider selection, policy enforcement and threat-driven migration decisions.

The experiments demonstrate successful classical-to-post-quantum migration, application independence, policy-controlled legacy compatibility, provider failure handling and provider recovery within the evaluated scenarios.

These results support the feasibility of the proposed architecture under controlled experimental conditions. Production deployment, standardized TLS integration, formal security verification and large-scale distributed evaluation remain future work.
:::