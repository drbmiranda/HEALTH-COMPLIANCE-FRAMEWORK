# Production Readiness Plan

## Scope

This plan defines the work required to move `healthstack-vault-framework` from a working prototype to a production service suitable for a HIPAA-regulated environment.

Important: this plan does not claim HIPAA certification. It is an engineering and operations plan to build a system that can support HIPAA obligations when combined with the correct legal, administrative, and operational controls.

## Current State

As of April 27, 2026, the repository provides:

- a working MCP-style prototype server
- a persistent encrypted file-backed vault
- YAML-driven access policy
- basic audit event generation
- role-based redaction for `get-patient`
- automated prototype tests

It does not yet provide:

- cloud KMS or HSM-backed key management
- production identity, SSO, MFA, or service-to-service auth
- Postgres-backed immutable audit logging
- production-grade redaction for free text
- formal infrastructure hardening and monitoring
- disaster recovery, backup restore validation, or incident response

## 30-Day Engineering Backlog

### Week 1: Identity And Secrets

1. Replace request-supplied actor metadata with signed identity tokens.
2. Add OIDC verification for users and workload identity for services.
3. Move all secrets to a managed secret store.
4. Remove local key-file dependency from `vault-sdk`.
5. Add environment validation that fails startup if required secrets or KMS config are missing.

### Week 2: Vault And Policy Hardening

1. Replace file-backed vault storage with a managed database or object store plus metadata DB.
2. Replace local AES key file with envelope encryption using cloud KMS.
3. Replace the handwritten YAML parser with a production YAML library and schema validation.
4. Add signed, versioned policy bundles with startup validation.
5. Add policy change approval workflow in CI.

### Week 3: Audit, Monitoring, And Resilience

1. Write audit events to Postgres using [schema.sql](/Users/drb/healthstack-vault-framework/audit-logs/schema.sql:1).
2. Add durable fallback queue for audit failures.
3. Add structured logs, metrics, and tracing.
4. Add alerting for denied spikes, injection blocks, audit write failures, and policy load failures.
5. Add backup and restore tests for vault and audit data.

### Week 4: Production Guardrails

1. Add tenant isolation tests and authorization regression tests.
2. Add free-text PHI scrubber with deterministic tests.
3. Add rate limiting, request size limits, and circuit breakers.
4. Add deployment manifests, health checks, and blue-green or canary rollout support.
5. Run formal security review, tabletop incident drill, and go-live checklist.

## 90-Day Workstreams

### Platform

- deploy the gateway in private subnets
- terminate TLS with managed certificates
- restrict ingress to approved clients
- isolate prod, staging, and dev accounts/projects
- enable immutable infrastructure and patch cadence

### Security

- centralize authN/authZ
- implement MFA for privileged access
- add admin break-glass workflow
- add vulnerability scanning, SBOM generation, and container signing
- implement SIEM forwarding and alert tuning

### Compliance Operations

- designate security official and incident owner
- maintain asset inventory and data flow diagrams
- complete risk analysis and risk treatment register
- review all vendors for BAAs where required
- publish retention, disposal, and access review procedures

## Target Production Architecture

### MCP Gateway

- stateless service
- official MCP SDK transport
- signed identity verification
- policy engine loaded from versioned YAML
- request-level audit hooks

### Vault

- encrypted data store for PHI
- KMS-backed envelope encryption
- tokenization service separated from application DB
- regional routing implemented server-side

### Audit Plane

- append-only Postgres table
- backup, retention, and integrity checks
- alerts on write failures and suspicious access patterns

### Operations Plane

- secrets manager
- SIEM
- metrics and tracing
- CI/CD with approval gates

## Definition Of Production Ready

The system is ready for controlled production launch only when all of the following are true:

1. No PHI is stored outside the vault boundary.
2. All user and service access is authenticated and authorized through trusted identity systems.
3. All encryption keys are managed outside the app host.
4. All policy files are schema-validated and approved before release.
5. All read, deny, and block paths write immutable audit records.
6. Restore tests succeed for vault and audit data.
7. Incident response, on-call, and breach workflows are documented and exercised.
8. Security review and legal/compliance review are complete.

## Immediate Next Repo Tasks

1. Add `packages/mcp-gateway/src/policies/policy.schema.json`.
2. Add `packages/mcp-gateway/src/policies/classification.schema.json`.
3. Add `packages/mcp-gateway/src/adapters/postgres-audit-writer.ts`.
4. Add `packages/vault-sdk/src/kms-envelope-encryption.ts`.
5. Add `infra/` deployment manifests and environment templates.
6. Add `docs/runbooks/incident-response.md`.
7. Add `docs/architecture/data-flow.md`.

## External Guidance

- HHS Security Rule overview: https://www.hhs.gov/hipaa/for-professionals/security/index.html
- HHS Security Rule summary: https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html
- HHS technical safeguards FAQ: https://www.hhs.gov/hipaa/for-professionals/faq/technical-safeguards/index.html
- NIST SP 800-66 Rev. 2, published February 14, 2024: https://csrc.nist.gov/pubs/sp/800/66/r2/final
