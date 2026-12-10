# Cryptographic Agility Framework — Second Review Prototype

This prototype demonstrates:
- A stable abstraction API
- An algorithm registry
- Policy-driven selection
- Client/server capability negotiation over a local TCP connection
- Explicit fallback and strict-policy rejection
- A real classical X25519 + HKDF shared-secret demonstration
- Unit tests for negotiation and policy enforcement

## Important implementation boundary

The negotiation demo advertises algorithm capabilities and selects a mutually supported
mechanism. The `ML-KEM-768` and `HYBRID-X25519-MLKEM768` entries are currently **capability
entries only**; they are not yet used to perform a real PQC or hybrid key exchange.
The classical X25519 demonstration is a real cryptographic operation using `cryptography`.

The TCP negotiation prototype is for a localhost academic demonstration. It is not a
production secure protocol: it does not authenticate peers or cryptographically bind the
negotiation transcript. Do not use it to protect real data.

## Setup (Windows PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

## Run the demonstration

From the project root:

```powershell
python main.py
```

The demo runs three cases:
1. PQC preferred, both peers support hybrid: hybrid is selected (negotiation demonstration).
2. PQC preferred, server supports only ECDH: permitted fallback to ECDH.
3. Hybrid required, server lacks hybrid: negotiation is rejected.

It also runs a real X25519 shared-secret check.

## Run tests

```powershell
pytest -q
```

## Project structure

- `core/crypto_api.py`: stable application-facing interface
- `core/algorithm_registry.py`: supported mechanism metadata
- `core/policy_engine.py`: policy validation and permitted algorithms
- `core/negotiation.py`: deterministic capability negotiation
- `providers/classical.py`: real X25519 shared-secret example
- `providers/pqc.py`: PQC capability adapter placeholder
- `providers/hybrid.py`: hybrid capability adapter placeholder
- `client/client.py`, `server/server.py`: TCP capability exchange
- `tests/`: automated tests

## Next implementation milestones

1. Replace the PQC capability placeholder with an actual ML-KEM provider (OpenSSL 3.5+
   or a compatible liboqs binding).
2. Implement a standardized hybrid key combiner using the component shared secrets and
   a suitable KDF, following the selected protocol specification.
3. Authenticate and bind negotiation messages to the secure-channel handshake.
4. Add TLS 1.3 integration and interoperability tests.
5. Add performance measurements and key/certificate lifecycle management.



# Cryptographic Agility for Post-Quantum Migration(after third review)

A modular, policy-driven and threat-aware cryptographic agility framework supporting classical, post-quantum and hybrid key-establishment mechanisms.

## Academic project

**Student:** Raja Bhargavi Kuppa  
**Roll number:** MT25MCS009  
**Project:** M.Tech Computer Science and Engineering  
**Guide:** Dr. R. B. Keskar

## 1. Problem statement

Design a cryptographic agility framework that allows an application to switch between classical, post-quantum and hybrid cryptographic algorithms without major architectural changes.

## 2. Motivation

The transition to post-quantum cryptography requires applications to adapt to changing security requirements, algorithm deprecation, provider availability and interoperability constraints.

Replacing cryptographic algorithms directly within application business logic increases maintenance complexity and migration effort.

This project investigates a common abstraction layer that separates cryptographic decisions from application functionality.

## 3. Features

- Modular cryptographic provider architecture.
- Thirteen implemented key-establishment mechanisms.
- Independent client and server security policies.
- Dynamic cryptographic negotiation.
- Threat-aware policy adaptation.
- Dependency-aware algorithm restrictions.
- Authenticated session establishment.
- AES-256-GCM and ChaCha20-Poly1305 application encryption.
- Legacy endpoint compatibility handling.
- Runtime provider availability assessment.
- Controlled fallback and secure rejection.
- Persistent accepted-advisory state.
- Security and migration audit logging.
- Application-independent SDK.
- Interactive Streamlit demonstration dashboard.
- Reproducible experimental benchmarking.

## 4. Supported key-establishment mechanisms

### Classical

| Mechanism | Family |
|---|---|
| X25519 | Elliptic-curve Diffie–Hellman |
| X448 | Elliptic-curve Diffie–Hellman |
| ECDH-P256 | Elliptic-curve Diffie–Hellman |
| ECDH-P384 | Elliptic-curve Diffie–Hellman |

### Post-quantum

| Mechanism | Family |
|---|---|
| ML-KEM-512 | Module-lattice-based KEM |
| ML-KEM-768 | Module-lattice-based KEM |
| ML-KEM-1024 | Module-lattice-based KEM |
| FrodoKEM-976-AES | Lattice-based KEM |

### Hybrid

- HYBRID-X25519-MLKEM512
- HYBRID-X25519-MLKEM768
- HYBRID-X25519-MLKEM1024
- HYBRID-P256-MLKEM768
- HYBRID-P384-MLKEM1024

The hybrid constructions are experimental framework mechanisms and are not claimed to be standardized TLS hybrid groups.

## 5. Security policy modes

| Mode | Behaviour |
|---|---|
| CLASSICAL_ONLY | Restricts selection to classical mechanisms |
| PQC_PREFERRED | Supports configured preference ordering across permitted mechanisms |
| PQC_ONLY | Restricts selection to post-quantum mechanisms |
| HYBRID_REQUIRED | Requires an eligible hybrid mechanism |

Actual selection depends on endpoint capabilities, policy allowlists, preference ordering and runtime provider availability.

## 6. System architecture

See [Architecture documentation](docs/ARCHITECTURE.md).

## 7. Experimental environment

The verified development environment uses:

- Ubuntu 24.04 under WSL2.
- Python 3.12.3.
- Native liboqs 0.16.0.
- liboqs-python 0.16.0.2.
- Python cryptography library.
- pytest.
- Streamlit.
- pandas and matplotlib.

Exact Python dependencies are recorded in requirements.txt and experimental environment metadata.

## 8. Installation

Clone the repository:

```bash
git clone https://github.com/Raja-Bhargavi/Cryptographic-Agility-Framework.git
cd Cryptographic-Agility-Framework
```

Create a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the native liboqs dependency using the instructions in [Installation guide](docs/INSTALLATION.md).

Install Python dependencies:

```bash
python -m pip install -r requirements.txt
```

Activate the configured experimental environment:

```bash
source setup_environment.sh
```

Generate a temporary demonstration pre-shared key:

```bash
export CRYPTO_AGILITY_PSK="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Both communicating endpoints must possess the same securely provisioned key.

Never commit the pre-shared key to version control.

## 9. Running the framework

Interactive cryptographic negotiation:

```bash
python main.py
```

Application demonstrations:

```bash
python -m applications.demo
```

Interactive dashboard:

```bash
python -m streamlit run applications/dashboard.py --server.address 127.0.0.1 --server.port 8501
```

Open http://127.0.0.1:8501 in a browser.

## 10. Automated testing

```bash
python -m pytest -q
```

The v0.9.0 benchmark evaluation checkpoint passed 345 automated regression tests.

## 11. Experimental evaluation

Execute the complete benchmark pipeline:

```bash
python -m benchmarks.run_all
```

The pipeline evaluates:

- Provider initialization and key-establishment latency.
- Dynamic negotiation latency.
- Authenticated encryption performance.
- Authenticated TCP handshake latency.
- Serialized protocol communication overhead.
- Application request performance.
- Threat-driven migration.
- Provider failure and recovery.
- Randomized interleaved provider performance.

Generated datasets and figures are stored in results/.

Archived experimental runs include environment metadata, source commit information, execution logs and SHA-256 file checksums.

## 12. Experimental results

The verified benchmark evaluation covered:

| Metric | Result |
|---|---:|
| Key-establishment mechanisms | 13 |
| Randomized provider measurements | 3,900 |
| Authenticated TCP handshake measurements | 1,300 |
| Application configurations | 18 |
| Correct application responses | 1,800/1,800 |
| Migration scenarios | 6 |
| Correct migration outcomes | 600/600 |

These results describe the evaluated experimental scenarios and do not establish universal correctness or production reliability.

See [Experimental findings](docs/EXPERIMENTAL_FINDINGS.md).

## 13. Security considerations

The framework is an academic research prototype using a custom authenticated communication protocol.

It is not a production TLS implementation and has not undergone formal cryptographic verification or independent security certification.

See [Security review](docs/SECURITY_REVIEW.md).

## 14. Future work

- Standardized TLS integration.
- Post-quantum digital signatures.
- Authenticated external security advisory feeds.
- Active-session rekeying.
- Cross-language application integration.
- Tamper-evident audit logging.
- Distributed and large-scale experimental evaluation.
- Independent security assessment.

## 15. Research contribution

The project investigates the integration and experimental evaluation of cryptographic provider abstraction, policy-driven negotiation, threat-aware adaptation, provider resilience and application-independent post-quantum migration within a common framework.

It does not claim to invent the underlying cryptographic algorithms, hybrid cryptography or negotiation protocols.