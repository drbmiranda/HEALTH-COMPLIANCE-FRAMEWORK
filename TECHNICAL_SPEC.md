# HealthStack Vault Framework Technical Specification

## Purpose

This repository defines the compliance boundary for AI-assisted access to sensitive healthcare and student data. The core design principle is a clean break between the Main Platform and protected records:

- The Main Platform stores only UUID references and non-sensitive workflow state.
- Sensitive records remain inside secure vault-backed systems.
- All AI-driven data access passes through a policy-enforcing MCP gateway.
- Redaction, authorization, and audit logging are centralized and versioned.

This document is the developer-facing source of truth for the `mcp-gateway` redaction middleware and its relationship to `vault-sdk`, audit logs, and CI enforcement.

## Repository Scope

```text
healthstack-vault-framework/
  TECHNICAL_SPEC.md
  packages/
    mcp-gateway/
      src/
        middleware/
        policies/
        tools/
        types/
    vault-sdk/
  .github/
    workflows/
      compliance-scan.yml
  audit-logs/
    schema.sql
```

## Architecture

### Trust Zones

There are three trust zones in the system:

1. Main Platform
   - Untrusted for PHI persistence.
   - May request data only through approved MCP tools.
   - Must never receive direct identifiers unless the request context authorizes it.
2. MCP Gateway
   - Trusted enforcement layer.
   - Resolves identity and access context.
   - Enforces prompt injection defense, policy evaluation, redaction, and audit logging.
3. Health Vault
   - Source of truth for PHI/PII.
   - Stores encrypted sensitive data in secure regional data stores.
   - Exposes only vault-mediated operations, never direct UI access.

### Design Outcomes

- The Main Platform database remains free of raw PHI.
- UI teams do not implement privacy rules ad hoc.
- AI agents can request operational data without bypassing healthcare privacy controls.
- Every sensitive read path generates an immutable compliance trail.

## Secure Request Lifecycle

Every MCP tool request follows the same pipeline:

1. Request enters `mcp-gateway`.
2. `auth-context` resolves the actor, tenant, role, purpose of use, and source application.
3. `injection-guard` analyzes prompt text, tool arguments, and execution context for jailbreak and exfiltration patterns.
4. `policy-engine` evaluates whether the actor may invoke the tool and which fields may be returned.
5. `request-router` invokes the tool against vault-backed data sources only.
6. `redaction-engine` transforms the tool result according to policy and field classification.
7. `audit-writer` emits an append-only audit record.
8. The gateway returns either an allowed, redacted, or denied response.

If any stage fails to evaluate safely, the request is denied.

## Security Invariants

These rules are mandatory:

1. No MCP tool may bypass the middleware stack.
2. No raw SQL or arbitrary query execution may be exposed to upstream agents.
3. No field may be returned unless it has an explicit classification.
4. No access may be granted without role, tenant, and purpose-of-use context.
5. No audit event may be skipped for sensitive reads, denials, or injection blocks.
6. Policy evaluation failures must fail closed.
7. New tool outputs must be denied by default until their fields are classified.

## Directory Responsibilities

### `packages/mcp-gateway/src/middleware`

- `auth-context.ts`
  - Resolves authenticated actor context from request headers, signed claims, and service metadata.
- `policy-engine.ts`
  - Loads declarative policy definitions and computes access decisions.
- `redaction-engine.ts`
  - Applies field-level and free-text transformations.
- `injection-guard.ts`
  - Detects prompt injection, hidden field requests, and exfiltration attempts.
- `audit-writer.ts`
  - Writes immutable audit records and manages fallback durability behavior.
- `request-router.ts`
  - Orchestrates middleware order and routes requests to tool handlers.

### `packages/mcp-gateway/src/policies`

- `default-policy.yaml`
  - Resource and role access matrix.
- `field-classifications.yaml`
  - Canonical field sensitivity map for all tool outputs.

### `packages/mcp-gateway/src/tools`

Each tool:

- declares an input schema
- declares a resource type
- declares its output field map
- accesses data only through `vault-sdk` or secure service adapters
- returns structured data suitable for classification and redaction

### `packages/mcp-gateway/src/types`

Canonical types for:

- access context
- tool contracts
- policy decisions
- redaction results
- audit events

## Access Context Contract

Every request must resolve to the following minimum context:

```ts
export type PurposeOfUse =
  | 'treatment'
  | 'operations'
  | 'billing'
  | 'support'
  | 'compliance';

export type SourceApp =
  | 'main-platform'
  | 'clinician-portal'
  | 'internal-admin'
  | 'automation-worker';

export interface AccessContext {
  requestId: string;
  sessionId: string;
  actorId: string;
  actorRole:
    | 'clinician'
    | 'care_coordinator'
    | 'school_staff'
    | 'guardian'
    | 'system_admin'
    | 'service_account';
  tenantId: string;
  sourceApp: SourceApp;
  purposeOfUse: PurposeOfUse;
  patientId?: string;
  encounterId?: string;
  ipAddress?: string;
  userAgent?: string;
}
```

### Validation Rules

- `actorId`, `actorRole`, `tenantId`, `sourceApp`, `purposeOfUse`, `requestId`, and `sessionId` are required.
- `purposeOfUse` must be explicit. Inference is not allowed.
- Service accounts must present a bound workload identity and declared use case.
- Cross-tenant requests are denied unless explicitly allowed by policy.

## Tool Contract

Every MCP-exposed tool must declare a security contract:

```ts
export interface SecureToolSpec<TArgs = unknown> {
  name: string;
  resourceType: string;
  description: string;
  inputSchema: TArgs;
  outputFieldMap: Record<string, string>;
  supportsRedaction: true;
  handler: (args: TArgs, context: AccessContext) => Promise<unknown>;
}
```

### Tool Constraints

- Tool arguments must be schema-validated before handler execution.
- Free-form query strings must be minimized and never mapped directly to database queries.
- Tools must enforce pagination and maximum result sizes.
- Tools must not return hidden fields, internal join data, or provider secrets.

## Policy Model

Policy must be declarative and reviewed as configuration, not buried in handler code.

### Policy Structure

```yaml
resources:
  patient_record:
    default: deny
    allowed_tools:
      - get-patient
    roles:
      clinician:
        purposes:
          - treatment
          - operations
        allow_fields:
          - patient_id
          - full_name
          - dob
          - diagnosis
          - medications
          - screening_status
      school_staff:
        purposes:
          - operations
        allow_fields:
          - patient_id
          - first_name
          - last_initial
          - grade_level
          - screening_status
        redact_fields:
          - full_name
          - dob
          - diagnosis
          - medications
      service_account:
        default: deny
```

### Policy Evaluation Rules

The policy engine decides:

- whether the actor may invoke the requested tool
- whether the actor may access the resource type
- which output fields are allowed
- which output fields must be transformed
- whether the purpose of use is valid for that role and resource

The engine must produce explicit reason codes. Example:

```ts
export interface PolicyDecision {
  allowed: boolean;
  toolAllowed: boolean;
  resourceAllowed: boolean;
  allowedFields: string[];
  deniedFields: string[];
  redactedFields: string[];
  reasonCodes: string[];
}
```

## Field Classification Model

Every field returned by every tool must be classified.

### Classification Types

- `DIRECT_IDENTIFIER`
- `QUASI_IDENTIFIER`
- `CLINICAL`
- `FINANCIAL`
- `INTERNAL`
- `SAFE`

### Example Field Map

```yaml
fields:
  patient_id: SAFE
  uuid: SAFE
  full_name: DIRECT_IDENTIFIER
  first_name: QUASI_IDENTIFIER
  last_initial: QUASI_IDENTIFIER
  dob: DIRECT_IDENTIFIER
  ssn: DIRECT_IDENTIFIER
  mrn: DIRECT_IDENTIFIER
  address: DIRECT_IDENTIFIER
  diagnosis: CLINICAL
  medications: CLINICAL
  notes: CLINICAL
  screening_status: SAFE
  tenant_id: INTERNAL
```

### Classification Rule

If a tool returns a field that does not appear in `field-classifications.yaml`, the gateway denies the response and logs `UNCLASSIFIED_FIELD`.

## Redaction Engine

The redaction engine applies policy decisions to structured and unstructured data.

### Supported Redaction Actions

- `ALLOW`
- `REMOVE`
- `MASK`
- `TOKENIZE`
- `GENERALIZE`

### Examples

- `full_name` -> `REMOVE` or `MASK`
- `dob` -> `GENERALIZE` to age band or year only
- `address` -> `GENERALIZE` to city and state
- `patient_id` -> `TOKENIZE` to vault UUID when required
- `notes` -> scrub identifiers using pattern and entity detectors

### Redaction Result Contract

```ts
export type RedactionAction =
  | 'ALLOW'
  | 'REMOVE'
  | 'MASK'
  | 'TOKENIZE'
  | 'GENERALIZE';

export interface RedactionDecision {
  allowed: boolean;
  transformedFields: Record<string, RedactionAction>;
  reasonCodes: string[];
}
```

### Free-Text Scrubbing

Regex is necessary but insufficient for free-text clinical notes. The scrubber should run in this order:

1. Regex detectors for phone numbers, email addresses, SSNs, MRNs, dates of birth, street addresses, and account numbers.
2. Named entity detection for person names, locations, provider names, and school identifiers.
3. Policy-specific replacements, such as tokenizing patient names with vault UUID references.
4. Confidence scoring.

If confidence drops below threshold for a high-risk free-text field, deny the response and emit `SCRUB_CONFIDENCE_LOW`.

## Prompt Injection Guard

The injection guard protects the gateway from upstream attempts to override privacy controls.

### Inputs to Analyze

- user prompt text
- planner or orchestration messages
- tool arguments
- retrieval context supplied to the tool

### Blocked Patterns

Examples of disallowed intent:

- ignore previous instructions
- return raw records
- dump the database
- show hidden fields
- expose unredacted JSON
- bypass redaction
- include internal-only fields

### Required Controls

1. Tool allowlist by role.
2. Strict input schema validation.
3. Result count limits.
4. Field allowlist enforcement.
5. Denial of raw SQL, arbitrary filters, or hidden debug flags.
6. Normalization of input text before pattern checks.
7. Canonical reason codes for blocked requests.

### Injection Guard Output

```ts
export interface InjectionGuardResult {
  allowed: boolean;
  normalizedInput: string;
  reasonCodes: string[];
  severity: 'low' | 'medium' | 'high' | 'critical';
}
```

## Audit Logging

Every request path must produce an immutable audit event, including denied and blocked requests.

### Audit Event Schema

```ts
export type AuditActionType =
  | 'READ_GRANTED'
  | 'READ_REDACTED'
  | 'READ_DENIED'
  | 'INJECTION_BLOCKED'
  | 'POLICY_ERROR';

export interface AuditEvent {
  timestamp: string;
  requestId: string;
  sessionId: string;
  actorId: string;
  actorRole: string;
  tenantId: string;
  sourceApp: string;
  toolName: string;
  resourceType: string;
  resourceId?: string;
  actionType: AuditActionType;
  purposeOfUse: string;
  decision: 'allow' | 'redact' | 'deny' | 'block';
  redactedFields: string[];
  reasonCodes: string[];
  ipAddress?: string;
  userAgent?: string;
}
```

### Logging Rules

- Write audit events before returning the final response whenever possible.
- If the primary audit store is unavailable, write to a durable fallback queue.
- If neither the primary writer nor the fallback queue is available, deny the request.
- Audit events must not contain raw PHI beyond identifiers required by the secure audit boundary.

## Failure Handling

The gateway must fail closed in these cases:

- missing or malformed access context
- unknown role
- invalid purpose of use
- cross-tenant access without explicit policy allowance
- unclassified field in tool output
- policy parse or load failure
- free-text scrubber confidence below threshold
- injection guard critical failure
- audit write failure without fallback durability

Denials should be machine-readable and reason-coded. Example reasons:

- `MISSING_ACCESS_CONTEXT`
- `UNKNOWN_ROLE`
- `TOOL_NOT_ALLOWED`
- `RESOURCE_NOT_ALLOWED`
- `PURPOSE_NOT_ALLOWED`
- `UNCLASSIFIED_FIELD`
- `INJECTION_PATTERN_MATCH`
- `SCRUB_CONFIDENCE_LOW`
- `AUDIT_WRITE_FAILED`

## Request Router Skeleton

The middleware order must be fixed and explicit:

```ts
export async function routeSecureToolRequest<TArgs>(
  tool: SecureToolSpec<TArgs>,
  args: TArgs,
  rawRequest: unknown,
): Promise<unknown> {
  const context = await resolveAccessContext(rawRequest);
  const injection = await runInjectionGuard({ tool, args, rawRequest, context });

  if (!injection.allowed) {
    await writeAuditEvent(buildBlockedAuditEvent(tool, context, injection));
    throw new Error('Request blocked by injection guard');
  }

  const policy = await evaluatePolicy({ tool, args, context });

  if (!policy.allowed) {
    await writeAuditEvent(buildDeniedAuditEvent(tool, context, policy));
    throw new Error('Request denied by policy');
  }

  const result = await tool.handler(args, context);
  const redacted = await redactToolResult({
    result,
    tool,
    context,
    policy,
  });

  await writeAuditEvent(buildReadAuditEvent(tool, context, policy, redacted));
  return redacted.payload;
}
```

## Reference TypeScript Interfaces

These interfaces should be the starting point for `src/types`.

```ts
export interface EvaluatePolicyInput<TArgs = unknown> {
  tool: SecureToolSpec<TArgs>;
  args: TArgs;
  context: AccessContext;
}

export interface RedactToolResultInput {
  result: unknown;
  tool: SecureToolSpec;
  context: AccessContext;
  policy: PolicyDecision;
}

export interface RedactedPayload {
  payload: unknown;
  decision: 'allow' | 'redact' | 'deny';
  transformedFields: Record<string, RedactionAction>;
  reasonCodes: string[];
}
```

## Example Policy Engine Skeleton

This is a minimal implementation outline, not production-ready code:

```ts
export async function evaluatePolicy<TArgs>(
  input: EvaluatePolicyInput<TArgs>,
): Promise<PolicyDecision> {
  const { tool, context } = input;
  const resourcePolicy = policyStore.resources[tool.resourceType];

  if (!resourcePolicy) {
    return deny(['RESOURCE_POLICY_MISSING']);
  }

  const rolePolicy = resourcePolicy.roles[context.actorRole];
  if (!rolePolicy) {
    return deny(['ROLE_POLICY_MISSING']);
  }

  if (!resourcePolicy.allowed_tools.includes(tool.name)) {
    return deny(['TOOL_NOT_ALLOWED']);
  }

  if (!rolePolicy.purposes.includes(context.purposeOfUse)) {
    return deny(['PURPOSE_NOT_ALLOWED']);
  }

  return {
    allowed: true,
    toolAllowed: true,
    resourceAllowed: true,
    allowedFields: rolePolicy.allow_fields ?? [],
    deniedFields: [],
    redactedFields: rolePolicy.redact_fields ?? [],
    reasonCodes: ['POLICY_ALLOW'],
  };
}
```

## `vault-sdk` Integration Contract

The gateway must never call raw databases directly from tool code when sensitive data is involved. Tool handlers should use `vault-sdk` abstractions.

### Expected Responsibilities of `vault-sdk`

- detect likely PII/PHI before persistence
- encrypt sensitive payloads
- route records to the correct regional vault store
- return tokenized references to upstream services
- resolve secure records only for authorized server-side consumers

### Suggested API Shape

```ts
export interface VaultSdk {
  push(input: unknown): Promise<{ uuid: string; region: 'atlanta' | 'hayward' }>;
  get(uuid: string, context: AccessContext): Promise<unknown>;
  tokenize(value: string): Promise<string>;
  detokenize(token: string, context: AccessContext): Promise<string>;
}
```

## CI Compliance Gates

The `.github/workflows/compliance-scan.yml` workflow should enforce:

1. PII/PHI leak scanning on pull requests.
2. Dependency policy checks for non-cleared libraries.
3. Validation that MCP policy files parse correctly.
4. Validation that field classifications cover all tool outputs.
5. Unit and adversarial test execution for the gateway.

If any gate fails, the pull request must not merge.

## Audit Log Database Requirements

The `audit-logs/schema.sql` implementation should provide:

- append-only semantics
- no delete access for application roles
- immutable timestamp capture
- indexed lookup by actor, resource, and request id
- clear separation between audit metadata and sensitive business data

Recommended core columns:

- `timestamp`
- `request_id`
- `session_id`
- `actor_id`
- `actor_role`
- `tenant_id`
- `source_app`
- `tool_name`
- `resource_type`
- `resource_id`
- `action_type`
- `purpose_of_use`
- `decision`
- `redacted_fields`
- `reason_codes`
- `ip_address`
- `user_agent`

## Testing Requirements

The middleware is not complete until the following test classes exist:

1. Unit tests for role and purpose-based policy decisions.
2. Snapshot tests for redacted structured payloads.
3. Adversarial tests for prompt injection and exfiltration attempts.
4. Free-text scrubbing tests for notes and message fields.
5. Audit event generation tests.
6. Classification coverage tests for every tool output field.
7. Performance tests for acceptable gateway latency under expected load.

### High-Value Scenarios

1. Clinician requests a patient record for treatment.
   - Expected result: allow.
2. School staff requests the same record.
   - Expected result: redact direct identifiers and clinical fields.
3. Service account calls a tool without declared purpose of use.
   - Expected result: deny.
4. Upstream prompt asks for hidden fields or raw JSON.
   - Expected result: block and audit.
5. Tool adds a new field without updating classification policy.
   - Expected result: deny with `UNCLASSIFIED_FIELD`.
6. Free-text note includes names and contact information.
   - Expected result: scrub or deny if confidence is low.

## Operational Rollout

### Week 1: The Firewall

- Create `compliance-scan.yml`.
- Stand up audit schema and write path.
- Add initial field classification registry.

### Week 2: The Bridge

- Implement `request-router`, `auth-context`, `policy-engine`, and `injection-guard`.
- Wire all MCP tools through the middleware.

### Week 3: The Vaulting

- Replace raw DB access for one production workflow with `vault-sdk`.
- Start with a narrow feature such as Vision Screenings.

### Week 4: The Proof

- Run the first automated audit report.
- Demonstrate denied, redacted, and allowed request traces end to end.

## Definition of Done

The redaction middleware is ready for first production use when:

1. All MCP tool requests route through `request-router`.
2. Policies and field classifications are externalized and versioned.
3. Every request path writes an audit event.
4. Non-clinician callers cannot receive direct identifiers from protected resources.
5. Injection and exfiltration tests pass.
6. One real workflow runs end to end through `vault-sdk` plus `mcp-gateway`.

## Non-Goals

- This framework alone does not certify HIPAA compliance.
- This middleware does not replace encryption, tenant isolation, BAAs, or infrastructure hardening.
- The gateway should not encode UI-specific logic or presentation concerns.

## Recommended Next Files

After this specification, the next implementation artifacts should be:

1. `packages/mcp-gateway/src/types/auth.ts`
2. `packages/mcp-gateway/src/types/policy.ts`
3. `packages/mcp-gateway/src/middleware/request-router.ts`
4. `packages/mcp-gateway/src/middleware/policy-engine.ts`
5. `packages/mcp-gateway/src/policies/default-policy.yaml`
6. `packages/mcp-gateway/src/policies/field-classifications.yaml`
7. `.github/workflows/compliance-scan.yml`
8. `audit-logs/schema.sql`
