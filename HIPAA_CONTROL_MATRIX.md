# HIPAA Control Matrix

## Purpose

This matrix maps the framework to major HIPAA Security Rule control areas and records current status. It is a working engineering matrix, not a legal opinion.

Status values:

- `Present`: implemented in the repo in some form
- `Partial`: some control logic exists, but not at production standard
- `Missing`: not meaningfully implemented yet

## Administrative Safeguards

| Control Area | What HIPAA Expects | Repo Mapping | Status | Next Action |
| --- | --- | --- | --- | --- |
| Security management process | Risk analysis and risk management for ePHI | No formal risk register or assessment artifacts in repo | Missing | Add risk analysis, threat model, and remediation tracker |
| Assigned security responsibility | Named security official and accountable owner | No documented owner in repo | Missing | Add ownership docs and operating model |
| Workforce security | Appropriate authorization and supervision | Prototype role model only | Partial | Integrate with enterprise IAM and access review workflow |
| Information access management | Role-based access and minimum necessary use | YAML policy + redaction engine | Partial | Replace request-supplied identity with trusted auth and expand coverage to all tools |
| Security awareness and training | Training and security procedures | Not represented in code | Missing | Create ops documentation and training plan |
| Security incident procedures | Detect, respond, document incidents | No runbooks or alerting | Missing | Add incident runbooks and alert workflows |
| Contingency plan | Backup, restore, emergency mode operations | No tested restore path in repo | Missing | Add backup/restore automation and DR plan |
| Evaluation | Periodic technical and nontechnical evaluation | Basic tests only | Partial | Add control validation schedule and review checklist |
| Business associate arrangements | Contracts and BAAs where required | Not represented in code | Missing | Track vendors and BAA status outside app code |

## Physical Safeguards

| Control Area | What HIPAA Expects | Repo Mapping | Status | Next Action |
| --- | --- | --- | --- | --- |
| Facility access controls | Restrict physical system access | Not represented in repo | Missing | Enforce through cloud and org infrastructure |
| Workstation use | Policies for workstation use | Not represented in repo | Missing | Add endpoint and admin access standards |
| Workstation security | Secure endpoints handling ePHI | Not represented in repo | Missing | Add endpoint security requirements |
| Device and media controls | Disposal, reuse, accountability, backup | Not represented in repo | Missing | Add operational procedures and backup policy |

## Technical Safeguards

| Control Area | What HIPAA Expects | Repo Mapping | Status | Next Action |
| --- | --- | --- | --- | --- |
| Access control | Unique user identification, emergency access, automatic controls | Access context and role checks in gateway | Partial | Add trusted identity provider, MFA, session controls, break-glass process |
| Audit controls | Hardware/software mechanisms to record activity | Audit event generation and SQL schema | Partial | Write to Postgres and SIEM, enforce retention and alerts |
| Integrity | Protect ePHI from improper alteration/destruction | Fail-closed routing and append-only audit schema draft | Partial | Add DB integrity checks, signed policies, and storage durability controls |
| Person or entity authentication | Verify who is accessing ePHI | Prototype request metadata only | Missing | Implement OIDC/JWT verification and workload identity |
| Transmission security | Protect ePHI in transit | Not implemented in repo transport layer | Missing | Add TLS, mTLS or signed service calls, and ingress restrictions |

## Framework Component Mapping

| Component | Control Contribution | Current Status |
| --- | --- | --- |
| `packages/mcp-gateway/src/policies/*` | Minimum necessary access policy | Present |
| `packages/mcp-gateway/prototype/gateway.mjs` | Request enforcement pipeline | Present |
| `packages/mcp-gateway/prototype/mcp-server.mjs` | Tool gateway entrypoint | Partial |
| `packages/vault-sdk/index.mjs` | Persistent encrypted PHI storage | Partial |
| `audit-logs/schema.sql` | Append-only audit data model | Partial |
| `.github/workflows/compliance-scan.yml` | Shift-left scanning | Partial |

## Red Flags Before Production

The following items block any claim of production readiness:

1. Identity is not trusted yet; callers can still supply actor metadata in the prototype path.
2. Vault keys are still host-local rather than KMS-managed.
3. Audit events are not yet persisted to a protected production store.
4. Free-text redaction is not production-grade.
5. Infrastructure, monitoring, incident response, and backup controls are not yet implemented.

## Reference Guidance

- HHS Security Rule overview: https://www.hhs.gov/hipaa/for-professionals/security/index.html
- HHS Security Rule summary: https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html
- HHS technical safeguards FAQ: https://www.hhs.gov/hipaa/for-professionals/faq/technical-safeguards/index.html
- NIST SP 800-66 Rev. 2: https://csrc.nist.gov/pubs/sp/800/66/r2/final
