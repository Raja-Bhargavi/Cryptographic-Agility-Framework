# System Architecture

## 1. Architectural objective

The framework separates application business logic from cryptographic algorithm selection, execution and migration decisions.

Applications interact with a common SDK, while the cryptographic control layer manages policies, capabilities, providers and security events.

## 2. Logical architecture

```mermaid
flowchart TD
    A[E-commerce] --> SDK
    B[Messaging] --> SDK
    C[File transfer] --> SDK

    SDK[Application SDK] --> API[Cryptographic control layer]

    API --> REG[Algorithm registry]
    API --> POL[Policy engine]
    API --> NEG[Dynamic negotiation]
    API --> HEALTH[Provider health manager]

    EVENT[Authorized security event] --> THREAT[Threat manager]
    THREAT --> RESPONSE[Response engine]
    RESPONSE --> POL
    RESPONSE --> STORE[Persistent security state]

    NEG --> PROVIDER[Common provider interface]

    PROVIDER --> CLASSICAL[Classical providers]
    PROVIDER --> PQC[PQC providers]
    PROVIDER --> HYBRID[Hybrid providers]

    CLASSICAL --> SESSION[Authenticated session establishment]
    PQC --> SESSION
    HYBRID --> SESSION

    SESSION --> AEAD[Authenticated application encryption]
    AEAD --> TCP[TCP transport]

    NEG --> AUDIT[Audit logging]
    RESPONSE --> AUDIT
    SESSION --> AUDIT
```

## 3. Cryptographic provider abstraction

Each key-establishment provider exposes a common lifecycle:

- client_start
- server_respond
- client_finish
- cleanup

This allows negotiation and application code to operate without directly implementing algorithm-specific cryptographic operations.

## 4. Authenticated communication workflow

```mermaid
sequenceDiagram
    participant A as Client application
    participant C as Secure client
    participant S as Secure server
    participant B as Server application

    A->>C: Application request
    C->>S: Capabilities, policy and client nonce
    S->>C: Server authentication challenge
    C->>S: Client authentication proof
    S->>C: Negotiation outcome

    Note over C,S: Continue only if authentication and policy checks succeed

    C->>S: Client key-establishment material
    S->>C: Server key-establishment material

    Note over C,S: Derive transcript-bound session keys
    C<<->>S: Mutual key confirmation

    C->>S: Authenticated encrypted application request
    S->>B: Decrypted request
    B->>S: Business response
    S->>C: Authenticated encrypted response
    C->>A: Application response
```

This sequence is a conceptual representation of the successful communication path. The implementation contains additional validation and confirmation messages.

## 5. Threat-driven migration

```mermaid
flowchart TD
    E[Security advisory] --> A{Authorized?}

    A -->|No| R[Reject event and retain policy]
    A -->|Yes| B{Blocking response required?}

    B -->|No| L[Generate alert]
    B -->|Yes| C[Identify affected algorithms and dependent hybrids]

    C --> D[Update effective policy]
    D --> P[Persist accepted blocking advisory]
    D --> N[Negotiate new connection]

    N --> M{Permitted common algorithm available?}

    M -->|Yes| S[Establish authenticated session]
    M -->|No| F[Reject connection]

    R --> LOG[Record audit outcome]
    L --> LOG
    S --> LOG
    F --> LOG
```

The framework does not force an incompatible remote endpoint to support an unavailable algorithm. It either selects a mutually supported permitted mechanism or rejects the connection.

## 6. Application independence

The application handlers perform business operations such as order processing, message handling and file integrity verification.

Algorithm selection, provider execution, authentication and encryption are handled by the framework.

Applications require initial SDK integration, but subsequent supported cryptographic changes do not require algorithm-specific modifications to the business handlers.

## 7. Provider resilience

Runtime capability filtering excludes unavailable cryptographic providers before negotiation.

Fallback is permitted only when both endpoint policies permit the remaining mechanism. Strict PQC or hybrid policies reject communication when their security requirements cannot be satisfied.

## 8. Architectural boundaries

The current framework is a Python research prototype using a custom authenticated TCP protocol.

Production TLS integration, certificate-based authentication, active-session rekeying and cross-language service integration are future extensions.