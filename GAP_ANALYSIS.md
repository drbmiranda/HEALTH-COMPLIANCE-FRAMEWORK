# Gap Analysis

## Executive Summary

`healthstack-vault-framework` is a credible secure-architecture prototype. It demonstrates the right separation of concerns:

- PHI stays in a vault boundary
- the gateway enforces policy before returning data
- non-clinician requests are redacted
- access decisions are auditable

However, the repo is still materially short of production readiness for HIPAA-regulated use. The largest gaps are identity trust, KMS-backed encryption, persistent audit storage, operational controls, and infrastructure maturity.

## What Exists Today

### Working Prototype Capabilities

- encrypted persistent vault storage in [packages/vault-sdk/index.mjs](/Users/drb/healthstack-vault-framework/packages/vault-sdk/index.mjs:1)
- YAML-driven policy loading in [yaml-loader.mjs](/Users/drb/healthstack-vault-framework/packages/mcp-gateway/prototype/yaml-loader.mjs:1)
- request enforcement pipeline in [gateway.mjs](/Users/drb/healthstack-vault-framework/packages/mcp-gateway/prototype/gateway.mjs:1)
- MCP-style tool server in [mcp-server.mjs](/Users/drb/healthstack-vault-framework/packages/mcp-gateway/prototype/mcp-server.mjs:1)
- append-only audit schema draft in [schema.sql](/Users/drb/healthstack-vault-framework/audit-logs/schema.sql:1)
- prototype tests covering authorization, redaction, injection blocking, persistence, and YAML loading

### Why This Matters

The framework already proves the core product idea:

- the Main Platform does not need direct PHI access
- AI tool access can be mediated centrally
- privacy rules can be managed as policy instead of UI logic

## Gap Categories

### 1. Identity And Authentication

Current state:

- request actors are still supplied by the caller in the prototype path
- there is no JWT verification, session validation, or workload identity

Required state:

- signed user identity tokens
- service-to-service identity
- MFA for privileged users
- short-lived credentials

Risk if unchanged:

- unauthorized callers can spoof role or purpose-of-use

### 2. Key Management

Current state:

- vault data is encrypted
- encryption keys are stored locally on disk in `.data/vault-key.bin`

Required state:

- KMS/HSM-backed key hierarchy
- key rotation policy
- access logging on key operations

Risk if unchanged:

- host compromise exposes the vault key and collapses the encryption boundary

### 3. Audit Logging

Current state:

- audit events are generated in memory
- SQL schema exists but is not wired into the running service

Required state:

- append-only Postgres writer
- retention and backup policy
- failure alerts
- operational queries and reporting

Risk if unchanged:

- there is no reliable production audit trail

### 4. Redaction And Content Safety

Current state:

- structured field redaction works
- prompt injection detection is pattern-based
- free-text PHI scrubbing is not implemented at production strength

Required state:

- robust free-text scrubbing
- schema-driven tool outputs
- adversarial tests
- stronger exfiltration controls

Risk if unchanged:

- unstructured notes or crafted prompts can leak PHI

### 5. Infrastructure And Operations

Current state:

- no deployment stack, network controls, monitoring, or runbooks in repo

Required state:

- private networking
- TLS everywhere
- centralized logging and metrics
- backup/restore automation
- incident response procedures

Risk if unchanged:

- the software may be sound while the operating environment remains noncompliant

## Priority Order

### P0: Must Fix Before Any Live PHI

1. Trusted authN/authZ
2. KMS-backed key management
3. Postgres-backed audit writer
4. Production policy parser and validation
5. Private deployment with TLS and secrets management

### P1: Required For Controlled Launch

1. Free-text redaction
2. Monitoring and alerting
3. Backup/restore testing
4. CI policy approval gates
5. Incident runbooks

### P2: Required For Scale And Assurance

1. SIEM integration
2. SBOM and signed build pipeline
3. periodic access review automation
4. automated audit reporting
5. formal tabletop exercises

## Team Message

Use this repo today as:

- the architectural source of truth
- a secure demo and proof-of-concept
- a place to harden policy and tool boundaries

Do not use this repo today as:

- a production PHI system
- the sole basis for a HIPAA claim
- a substitute for identity, infra, and operations controls

## Recommended Next Sprint

1. Replace prototype identity with verified JWT/OIDC auth.
2. Implement `postgres-audit-writer`.
3. Move vault key management to cloud KMS.
4. Replace the custom YAML parser with library-based parsing plus schema validation.
5. Add deployment manifests and secrets manager integration.

## Source Material

- HHS Security Rule overview: https://www.hhs.gov/hipaa/for-professionals/security/index.html
- HHS Security Rule summary: https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html
- NIST SP 800-66 Rev. 2: https://csrc.nist.gov/pubs/sp/800/66/r2/final
